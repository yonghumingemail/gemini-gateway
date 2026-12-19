"""按需懒解析 Tree-sitter / AST / 作用域正则符号索引（v3.1 Phase 2-B）。

设计要点：
1. 严格按需懒解析 + 线程安全 LRU 缓存（严禁冷启动全仓解析）；
2. 多级解析引擎与零退化回退：
   - 文件 > max_file_bytes（默认 1MB）直接跳过 AST，走流式轻量正则回退（engine="regex_fallback"）；
   - GW_ENABLE_TREESITTER 开启且 gw_core 原生扩展可用时，优先 Rust Tree-sitter（engine="tree_sitter"）；
   - .py 无 Tree-sitter 时回退标准库 ast.parse（engine="python_ast"）；
   - .cs 无 Tree-sitter 时走作用域栈感知的 C#/Unity 增强解析器（engine="regex_fallback"），
     完整保留 partial class、重载方法与泛型方法（绝不互相覆盖）。
"""
from __future__ import annotations

import ast
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Sequence
from itertools import islice
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fs_common import _BINARY_PROBE_BYTES
from path_guard import PathEscapeError, ensure_within_root, is_sensitive_path, resolve_safe_path
from redact import redact_secrets

try:
    import gw_core as _gw_core  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - 原生扩展缺失时回退 Python 解析器
    _gw_core = None

PARSER_VER = 1

_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_MAX_STREAM_SYMBOLS = 2000
_MAX_SIG_LEN = 200
_MAX_PERSISTED_SIG_LEN = 80
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class BinaryFileError(ValueError):
    """目标文件包含 NUL 字节，判定为二进制文件，拒绝解析符号。"""

_CS_KW_GUARD = (
    r"(?!(?:if|for|foreach|while|switch|catch|lock|using|return|new|else|do|try|"
    r"throw|yield|await|case|fixed|checked|unchecked|nameof|typeof|sizeof|default|"
    r"goto|break|continue|stackalloc|is|as|in|out|ref)\b)"
)

_CS_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "foreach",
        "while",
        "switch",
        "catch",
        "lock",
        "using",
        "return",
        "new",
        "else",
        "do",
        "try",
        "throw",
        "yield",
        "await",
        "case",
        "fixed",
        "checked",
        "unchecked",
        "nameof",
        "typeof",
        "sizeof",
        "default",
        "goto",
        "break",
        "continue",
        "stackalloc",
        "where",
        "get",
        "set",
        "init",
        "add",
        "remove",
    }
)

_CS_TYPE_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|abstract|sealed|static|partial|"
    r"readonly|ref|new|unsafe|file)\s+)*"
    r"(class|interface|struct|enum|record(?:\s+(?:class|struct))?)\s+"
    r"([A-Za-z_]\w*)"
)

_CS_METHOD_RE = re.compile(
    rf"^\s*(?:(?:public|private|protected|internal|static|virtual|override|abstract|"
    rf"sealed|async|extern|unsafe|new|partial|readonly)\s+)*"
    rf"{_CS_KW_GUARD}(?:[A-Za-z_][\w.\[\]?]*(?:\s*<[^(){{}};=]+>)?(?:\[\]|\?)*|\([^()]+\))\s+"
    rf"{_CS_KW_GUARD}(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*(?:<[^(){{}};=]+>)?\s*\("
)

_CS_EXPR_MEMBER_RE = re.compile(
    rf"^\s*(?:(?:public|private|protected|internal|static|virtual|override|abstract|"
    rf"sealed|async|extern|unsafe|new|partial|readonly)\s+)*"
    rf"{_CS_KW_GUARD}[A-Za-z_][\w.\[\]?]*(?:\s*<[^(){{}};=]+>)?(?:\[\]|\?)*\s+"
    rf"{_CS_KW_GUARD}([A-Za-z_]\w*)\s*=>"
)

_CS_CTOR_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|extern|unsafe)\s+)*"
    r"([A-Za-z_]\w*)\s*\("
)

_GENERIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("heading", re.compile(r"^(#{1,4})\s+(.+)$")),
    (
        "type",
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?"
            r"(?:(?:public|private|protected|internal|abstract|sealed|static|partial|declare)\s+)*"
            r"(?:class|interface|struct|enum|record|type|trait)\s+([A-Za-z_]\w*)"
        ),
    ),
    (
        "func",
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?(?:pub(?:\([^)]*\))?\s+)?"
            r"(?:async\s+)?(?:function|def|fn|func)\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)"
        ),
    ),
    (
        "method",
        re.compile(
            rf"^\s*(?:(?:public|private|protected|internal)\s+)?"
            rf"(?:static\s+|virtual\s+|override\s+|async\s+|sealed\s+|new\s+|extern\s+)*"
            rf"{_CS_KW_GUARD}[A-Za-z_][\w.\[\]?]*(?:\s*<[^(){{}};=]+>)?(?:\[\]|\?)?\s+"
            rf"{_CS_KW_GUARD}([A-Za-z_]\w*)\s*(?:<[^(){{}};=]+>)?\s*(?:\(|=>)"
        ),
    ),
)

def is_treesitter_enabled() -> bool:
    """读取 GW_ENABLE_TREESITTER 开关（默认开启，0/false/no/off 关闭）。"""
    raw = os.environ.get("GW_ENABLE_TREESITTER", "1").strip().lower()
    return raw not in _FALSE_VALUES


@dataclass(frozen=True, slots=True)
class SymbolRecord:
    """不可变符号记录。"""

    rel_path: str
    name: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "name": self.name,
            "qualified_name": self.qualified_name,
            "kind": self.kind,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "signature": self.signature,
        }


def _normalize_cache_key(path: Path) -> str:
    return os.path.normcase(os.path.realpath(path))


def _normalize_project_key(project_root: Path | str) -> tuple[str, Path]:
    real_root = Path(os.path.realpath(str(project_root)))
    return os.path.normcase(str(real_root)), real_root


def _normalize_rel_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/").lstrip("/")


def _strip_control_chars(text: str) -> str:
    if not text:
        return ""
    return _CTRL_CHAR_RE.sub("", text)


def _safe_symbol_text(value: str) -> str:
    return _strip_control_chars(redact_secrets(value, strict_source_mode=False)).strip()


def _file_status(root: Path, rel: str, case_insensitive: bool) -> tuple[str, int, int] | None:
    """Unsafe/case-aliased paths are hidden; a missing file remains a visible stale result."""
    try:
        resolved = resolve_safe_path(root, rel)
        if is_sensitive_path(root, resolved):
            return None
        try:
            st = os.stat(resolved)
            if case_insensitive:
                canonical = Path(os.path.realpath(resolved))
                try:
                    actual = canonical.relative_to(root).as_posix()
                except ValueError:
                    actual = rel
                if actual != rel and os.path.normcase(actual) == os.path.normcase(rel):
                    return None
            return "ok", int(st.st_mtime_ns), int(st.st_size)
        except OSError:
            return "missing", 0, 0
    except (PathEscapeError, ValueError, OSError):
        return None

def _sanitize_persisted_signature(signature: str, *, include_signature: bool = False) -> str:
    """持久化入库前脱敏并截断 signature（默认返回空串；开启时先剥离控制字符、再脱敏并截断 <=80）。"""
    if not include_signature or not signature:
        return ""
    return _safe_symbol_text(_strip_control_chars(signature))[:_MAX_PERSISTED_SIG_LEN]


def _line_signature(lines: list[str], line_no: int, fallback: str) -> str:
    if 1 <= line_no <= len(lines):
        sig = lines[line_no - 1].strip()
        if sig:
            return sig[:_MAX_SIG_LEN]
    return fallback[:_MAX_SIG_LEN]


def _parse_python_ast(rel_path: str, raw: str, lines: list[str]) -> list[SymbolRecord]:
    tree = ast.parse(raw)
    records: list[SymbolRecord] = []

    def _visit(stmts: list[ast.stmt], class_stack: list[str]) -> None:
        for node in stmts:
            if isinstance(node, ast.ClassDef):
                qname = ".".join([*class_stack, node.name])
                start_line = int(node.lineno)
                end_line = max(start_line, int(getattr(node, "end_lineno", None) or start_line))
                records.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        name=node.name,
                        qualified_name=qname,
                        kind="class",
                        start_line=start_line,
                        end_line=end_line,
                        signature=_line_signature(lines, start_line, node.name),
                    )
                )
                _visit(node.body, [*class_stack, node.name])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = ".".join([*class_stack, node.name])
                start_line = int(node.lineno)
                end_line = max(start_line, int(getattr(node, "end_lineno", None) or start_line))
                kind = "method" if class_stack else "func"
                records.append(
                    SymbolRecord(
                        rel_path=rel_path,
                        name=node.name,
                        qualified_name=qname,
                        kind=kind,
                        start_line=start_line,
                        end_line=end_line,
                        signature=_line_signature(lines, start_line, node.name),
                    )
                )

    _visit(tree.body, [])
    records.sort(key=lambda r: (r.start_line, r.end_line))
    return records


def _strip_cs_comments_and_strings(
    line: str,
    in_block_comment: bool,
    in_verbatim_string: bool,
) -> tuple[str, bool, bool]:
    """剥离 C# 注释与字符串字面量，仅保留可用于语法/大括号计数的代码骨架。"""
    if not in_block_comment and not in_verbatim_string:
        if "/" not in line and '"' not in line and "'" not in line:
            return line, False, False
    elif in_block_comment:
        if "*/" not in line:
            return "", True, False
    elif in_verbatim_string:
        if '"' not in line:
            return "", False, True
    out: list[str] = []
    i = 0
    n = len(line)
    in_string = False
    in_char = False

    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if in_verbatim_string:
            if ch == '"':
                if nxt == '"':
                    i += 2
                else:
                    in_verbatim_string = False
                    i += 1
            else:
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_string = False
                i += 1
            else:
                i += 1
            continue

        if in_char:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == "'":
                in_char = False
                i += 1
            else:
                i += 1
            continue

        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "@" and nxt == '"':
            in_verbatim_string = True
            i += 2
            continue
        if ch == "$" and nxt == "@" and i + 2 < n and line[i + 2] == '"':
            in_verbatim_string = True
            i += 3
            continue
        if ch == "@" and nxt == "$" and i + 2 < n and line[i + 2] == '"':
            in_verbatim_string = True
            i += 3
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out), in_block_comment, in_verbatim_string


def _parse_csharp_scoped(rel_path: str, lines: list[str]) -> list[SymbolRecord]:
    """C#/Unity 作用域栈感知解析器：追踪类/结构体/接口作用域并完整保留 partial/重载/泛型符号。"""
    mutable_records: list[dict[str, Any]] = []
    # 栈元素：(type_name, record_idx, body_brace_depth)
    type_stack: list[tuple[str, int, int]] = []
    # 待进入花括号的类型声明：(type_name, record_idx)
    pending_type: tuple[str, int] | None = None
    # 待进入花括号的成员声明：record_idx
    pending_member_idx: int | None = None
    # 正在追踪块体的成员：(record_idx, body_brace_depth)
    active_member: tuple[int, int] | None = None

    brace_depth = 0
    in_block_comment = False
    in_verbatim_string = False

    for line_no, raw_line in enumerate(lines, start=1):
        code, in_block_comment, in_verbatim_string = _strip_cs_comments_and_strings(
            raw_line, in_block_comment, in_verbatim_string
        )
        stripped = code.strip()
        sig = raw_line.strip()[:_MAX_SIG_LEN]

        # 跳过空行、特性注解 [SerializeField]、预处理指令 #region
        if stripped and not stripped.startswith("[") and not stripped.startswith("#"):
            # 1) 检查类型声明（class / interface / struct / enum / record）
            m_type = _CS_TYPE_RE.match(code)
            if m_type:
                raw_kind = m_type.group(1).split()[0]
                type_name = m_type.group(2)
                scope_names = [item[0] for item in type_stack]
                qname = ".".join([*scope_names, type_name])
                rec_idx = len(mutable_records)
                mutable_records.append(
                    {
                        "rel_path": rel_path,
                        "name": type_name,
                        "qualified_name": qname,
                        "kind": raw_kind,
                        "start_line": line_no,
                        "end_line": line_no,
                        "signature": sig,
                    }
                )
                pending_type = (type_name, rec_idx)
            else:
                # 2) 仅在类/结构体/接口直接成员层级匹配方法、构造函数、表达式体成员
                in_direct_type_body = bool(
                    type_stack
                    and brace_depth == type_stack[-1][2]
                    and active_member is None
                )
                if in_direct_type_body:
                    current_type_name = type_stack[-1][0]
                    scope_names = [item[0] for item in type_stack]
                    member_name: str | None = None
                    member_kind = "method"

                    m_method = _CS_METHOD_RE.match(code)
                    if m_method:
                        cand = m_method.group(1)
                        if cand not in _CS_CONTROL_KEYWORDS:
                            member_name = cand
                    else:
                        m_ctor = _CS_CTOR_RE.match(code)
                        if m_ctor and m_ctor.group(1) == current_type_name:
                            member_name = m_ctor.group(1)
                            member_kind = "method"
                        else:
                            m_expr = _CS_EXPR_MEMBER_RE.match(code)
                            if m_expr and m_expr.group(1) not in _CS_CONTROL_KEYWORDS:
                                member_name = m_expr.group(1)
                                member_kind = "method"

                    if member_name is not None:
                        qname = ".".join([*scope_names, member_name])
                        rec_idx = len(mutable_records)
                        mutable_records.append(
                            {
                                "rel_path": rel_path,
                                "name": member_name,
                                "qualified_name": qname,
                                "kind": member_kind,
                                "start_line": line_no,
                                "end_line": line_no,
                                "signature": sig,
                            }
                        )
                        # 如果是单行表达式体或接口/抽象方法（同行不含 '{' 且含 ';'），直接定界
                        if "{" not in code and ";" in code:
                            pending_member_idx = None
                        else:
                            pending_member_idx = rec_idx

        # 3) 按字符推进花括号深度并维护类型/成员作用域栈
        if "{" in code or "}" in code or ";" in code:
            for ch in code:
                if ch == "{":
                    brace_depth += 1
                    if pending_type is not None:
                        t_name, t_idx = pending_type
                        type_stack.append((t_name, t_idx, brace_depth))
                        pending_type = None
                    elif pending_member_idx is not None:
                        active_member = (pending_member_idx, brace_depth)
                        pending_member_idx = None
                elif ch == "}":
                    if active_member is not None and brace_depth == active_member[1]:
                        mutable_records[active_member[0]]["end_line"] = line_no
                        active_member = None
                    if type_stack and brace_depth == type_stack[-1][2]:
                        _, t_idx, _ = type_stack.pop()
                        mutable_records[t_idx]["end_line"] = line_no
                    brace_depth = max(0, brace_depth - 1)
                elif ch == ";":
                    if pending_type is not None and "{" not in code:
                        # 类似 `public record Foo(int X);` 单行无块体声明
                        _, t_idx = pending_type
                        mutable_records[t_idx]["end_line"] = line_no
                        pending_type = None
                    elif pending_member_idx is not None and active_member is None:
                        mutable_records[pending_member_idx]["end_line"] = line_no
                        pending_member_idx = None

    return [SymbolRecord(**item) for item in mutable_records]


def iter_regex_symbols(
    rel_path: str, lines: Iterable[str], is_md: bool
) -> Iterator[SymbolRecord]:
    """共用逐行匹配规则；索引、展示页和完整查询分别决定何时停止。"""
    patterns = _GENERIC_PATTERNS[:1] if is_md else _GENERIC_PATTERNS[1:]
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        for kind, pattern in patterns:
            match = pattern.match(line)
            if match:
                name = match.group(2).strip()[:80] if is_md else match.group(1)
                yield SymbolRecord(
                    rel_path=rel_path, name=name, qualified_name=name, kind=kind,
                    start_line=idx, end_line=0, signature=line.strip()[:_MAX_SIG_LEN],
                )
                break


def _parse_streaming_regex(target: Path, rel_path: str) -> list[SymbolRecord]:
    """大文件索引只消费有界前缀，不改变原来的索引配额。"""
    is_md = target.suffix.lower() in (".md", ".markdown")
    with target.open("r", encoding="utf-8-sig", errors="replace", newline=None) as fh:
        return list(islice(iter_regex_symbols(rel_path, fh, is_md), _MAX_STREAM_SYMBOLS))


def is_complete_small_index(engine: str, records: Sequence[SymbolRecord]) -> bool:
    # 通用正则只保存前缀。不能区分正好满额和被截断时，直接读取宁可重新解析。
    return engine != "regex_fallback" or len(records) < _MAX_STREAM_SYMBOLS


def parse_small_file_symbols(
    target: Path, rel_path: str, raw_bytes: bytes | None = None,
    *, checkpoint: Callable[[], None] | None = None,
) -> tuple[Iterable[SymbolRecord], str, int]:
    """解析已校验的小文件。通用正则惰性产出，单文件查询无需创建索引。"""
    norm_rel = _normalize_rel_path(rel_path)
    if raw_bytes is None:
        raw_bytes = target.read_bytes()
    if b"\x00" in raw_bytes[:_BINARY_PROBE_BYTES]:
        raise BinaryFileError(f"目标是二进制文件，无法解析符号：{rel_path}")
    # 去除 UTF-8 BOM 以防 Tree-sitter / AST 误判首行
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw_bytes = raw_bytes[3:]
    ext = target.suffix.lower()

    # 2) Tree-sitter 优先（受 GW_ENABLE_TREESITTER 控制）：
    #    走 gw_core 原生 Rust tree-sitter（零拷贝 + 释放 GIL）；
    #    gw_core 不可用或不支持该扩展名/失败时，无缝回退 AST / C# 作用域 / 正则解析。
    if is_treesitter_enabled() and _gw_core is not None:
        try:
            native_res = _gw_core.extract_symbols(raw_bytes, ext, norm_rel)
            if native_res is not None:
                raw_syms, total_lines = native_res
                records = [
                    SymbolRecord(
                        rel_path=item["rel_path"],
                        name=item["name"],
                        qualified_name=item["qualified_name"],
                        kind=item["kind"],
                        start_line=int(item["start_line"]),
                        end_line=int(item["end_line"]),
                        signature=item["signature"],
                    )
                    for item in raw_syms
                ]
                return records, "tree_sitter", int(total_lines)
        except Exception:
            pass

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    lines = raw_text.splitlines()
    total_lines = len(lines)

    def _checked_lines() -> Iterator[str]:
        # 没有符号的段落也要能中止，不能只在产出下一条符号时检查。
        for line in lines:
            if checkpoint is not None:
                checkpoint()
            yield line

    # 3) Python AST 回退
    if ext == ".py":
        try:
            return _parse_python_ast(norm_rel, raw_text, lines), "python_ast", total_lines
        except SyntaxError:
            return iter_regex_symbols(norm_rel, _checked_lines(), is_md=False), "regex_fallback", total_lines

    # 4) C#/Unity 作用域感知增强解析
    if ext == ".cs":
        return _parse_csharp_scoped(norm_rel, lines), "regex_fallback", total_lines

    # 5) 其余语言 / Markdown 轻量正则回退
    is_md = ext in (".md", ".markdown")
    return iter_regex_symbols(norm_rel, _checked_lines(), is_md=is_md), "regex_fallback", total_lines


_CachedSymbols = tuple[int, int, str, tuple[SymbolRecord, ...], int, bool]

class SymbolIndex:
    """线程安全、按需懒解析的 LRU 文件符号索引。"""

    def __init__(
        self,
        *,
        max_files: int = 512,
        max_file_bytes: int = 1_048_576,
        state_db: Any | None = None,
        persist_signatures: bool = False,
    ) -> None:
        self._max_files = max(1, int(max_files))
        self._max_file_bytes = max(1, int(max_file_bytes))
        self._state_db: Any | None = state_db
        self._persist_signatures: bool = bool(persist_signatures)
        self._lock = threading.Lock()
        # key: normalized real path -> (mtime_ns, size, engine, tuple[SymbolRecord, ...], total_lines, is_binary)
        self._cache: OrderedDict[str, _CachedSymbols] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._invalidation_gen: int = 0

    @property
    def state_db(self) -> Any | None:
        return self._state_db

    def bind_state_db(self, state_db: Any | None) -> None:
        """动态绑定或解绑持久化 StateDB（不改变 get_file_symbols / lookup_symbol 的 live parse 语义）。"""
        self._state_db = state_db

    def _resolve_target(
        self,
        project_root: Path,
        rel_path: str,
        target: Path | None,
        *,
        _verified: tuple[Path, Path, str, os.stat_result] | None = None,
    ) -> Path:
        """严格校验解析目标位于 project_root 内且非敏感文件，彻底封堵路径逃逸。"""
        if _verified is not None:
            return _verified[1]
        real_root = Path(os.path.realpath(project_root))
        if target is not None:
            resolved = Path(os.path.realpath(target))
            ensure_within_root(real_root, resolved)
        else:
            resolved = resolve_safe_path(real_root, rel_path)
        if is_sensitive_path(real_root, resolved):
            raise PathEscapeError(f"目标属于受保护的敏感文件，拒绝解析符号：{rel_path}")
        return resolved

    def _parse_file(
        self, target: Path, rel_path: str, file_size: int,
        *, _checkpoint: Callable[[], None] | None = None,
    ) -> tuple[list[SymbolRecord], str, int]:
        norm_rel = _normalize_rel_path(rel_path)

        # 1) 超大文件直接跳过 AST / Tree-sitter，先做头部二进制探测，再走流式轻量正则回退
        if file_size > self._max_file_bytes:
            with target.open("rb") as fh:
                head = fh.read(_BINARY_PROBE_BYTES)
            if b"\x00" in head:
                raise BinaryFileError(f"目标是二进制文件，无法解析符号：{rel_path}")
            records = _parse_streaming_regex(target, norm_rel)
            try:
                with target.open("rb") as fh:
                    total_lines = sum(1 for _ in fh)
            except OSError:
                total_lines = 0
            return records, "regex_fallback", total_lines

        records, engine, total_lines = parse_small_file_symbols(target, norm_rel, checkpoint=_checkpoint)
        # 只在构建索引时截断通用正则流。AST / Tree-sitter / C# 仍保留原本的完整列表。
        if not isinstance(records, list):
            records = list(islice(records, _MAX_STREAM_SYMBOLS))
        return records, engine, total_lines

    def _cache_miss(self, key: str, generation: int, entry: _CachedSymbols) -> None:
        with self._lock:
            self._misses += 1
            if self._invalidation_gen == generation:
                self._cache[key] = entry
                self._cache.move_to_end(key)
                while len(self._cache) > self._max_files:
                    self._cache.popitem(last=False)

    def get_file_symbols_with_meta(
        self,
        project_root: Path,
        rel_path: str,
        target: Path | None = None,
        *,
        _verified: tuple[Path, Path, str, os.stat_result] | None = None,
        _populate_cache: bool = True,
        _checkpoint: Callable[[], None] | None = None,
    ) -> tuple[tuple[SymbolRecord, ...], str, int]:
        """按需懒解析并缓存单文件符号及总行数，返回 (records, engine, total_lines)。"""
        if _verified is not None:
            _real_root, resolved, cache_key, st = _verified
        else:
            resolved = self._resolve_target(project_root, rel_path, target)
            st = resolved.stat()
            cache_key = _normalize_cache_key(resolved)
        mtime_ns = int(st.st_mtime_ns)
        file_size = int(st.st_size)
        ts_enabled = is_treesitter_enabled()

        with self._lock:
            gen_before = self._invalidation_gen
            cached = self._cache.get(cache_key)
            if cached is not None:
                c_mtime_ns, c_size, c_engine, c_records, c_total_lines, c_is_binary = cached
                if (
                    c_mtime_ns == mtime_ns
                    and c_size == file_size
                    and (c_is_binary or ts_enabled or c_engine != "tree_sitter")
                ):
                    self._cache.move_to_end(cache_key)
                    self._hits += 1
                    if c_is_binary:
                        raise BinaryFileError(f"目标是二进制文件，无法解析符号：{rel_path}")
                    return c_records, c_engine, c_total_lines

        # 锁外执行文件读取与解析，避免阻塞其他文件并发访问
        try:
            if _checkpoint is None:
                records, engine, total_lines = self._parse_file(resolved, rel_path, file_size)
            else:
                records, engine, total_lines = self._parse_file(
                    resolved, rel_path, file_size, _checkpoint=_checkpoint,
                )
                _checkpoint()
        except BinaryFileError:
            self._cache_miss(cache_key, gen_before, (mtime_ns, file_size, "binary", (), 0, True))
            raise
        frozen = tuple(records)
        if _populate_cache:
            self._cache_miss(cache_key, gen_before, (mtime_ns, file_size, engine, frozen, total_lines, False))
        return frozen, engine, total_lines

    def get_file_symbols(
        self,
        project_root: Path,
        rel_path: str,
        target: Path | None = None,
        *,
        _verified: tuple[Path, Path, str, os.stat_result] | None = None,
    ) -> tuple[list[SymbolRecord], str]:
        """按需懒解析并缓存单文件符号，返回 (records, engine)。"""
        records, engine, _total_lines = self.get_file_symbols_with_meta(
            project_root, rel_path, target=target, _verified=_verified
        )
        return list(records), engine

    def lookup_symbol(
        self,
        project_root: Path,
        rel_path: str,
        symbol: str,
        target: Path | None = None,
        *,
        _verified: tuple[Path, Path, str, os.stat_result] | None = None,
    ) -> tuple[list[SymbolRecord], list[SymbolRecord], str]:
        """在指定文件符号表中查找符号，返回 (matches, all_symbols, engine)。

        匹配优先级：
        1. 精确 qualified_name 匹配；
        2. 精确 name 匹配；
        3. qualified_name 的 `.symbol` 或 `::symbol` 后缀匹配。
        同一符号名（如 partial class / 重载方法 / 泛型方法）全部保留返回。
        """
        all_symbols, engine = self.get_file_symbols(
            project_root, rel_path, target=target, _verified=_verified
        )
        query = (symbol or "").strip()
        if not query:
            return [], all_symbols, engine

        exact_qname = [rec for rec in all_symbols if rec.qualified_name == query]
        if exact_qname:
            return exact_qname, all_symbols, engine

        exact_name = [rec for rec in all_symbols if rec.name == query]
        if exact_name:
            return exact_name, all_symbols, engine

        suffixes = (f".{query}", f"::{query}")
        matches = [rec for rec in all_symbols if rec.qualified_name.endswith(suffixes)]
        return matches, all_symbols, engine

    def invalidate(self, project_root: Path, rel_paths: Sequence[str]) -> int:
        """立即驱逐指定相对路径（含精确带分隔符目录前缀）的缓存条目，并清理已删除文件的 SQLite 幽灵符号。"""
        with self._lock:
            if not self._cache and self._state_db is None:
                self._invalidation_gen += 1
                return 0
        root_str = os.path.realpath(project_root)
        keys: list[str] = []
        missing_rels: list[str] = []
        for rel in rel_paths:
            clean_rel = _normalize_rel_path(str(rel))
            if not clean_rel:
                continue
            joined = os.path.join(root_str, clean_rel.replace("/", os.sep))
            if not os.path.exists(joined):
                missing_rels.append(clean_rel)
            # 优先与 get_file_symbols 的 _normalize_cache_key(realpath) 对齐，文件已删时回退 normpath
            try:
                norm_key = os.path.normcase(os.path.realpath(joined))
            except OSError:
                norm_key = os.path.normcase(os.path.normpath(joined))
            keys.append(norm_key)
        # 追加路径分隔符，避免 src 误驱逐 src2 等同前缀目录
        prefixes = tuple(key if key.endswith(os.sep) else key + os.sep for key in keys)
        with self._lock:
            self._invalidation_gen += 1
            before = len(self._cache)
            for key in keys:
                self._cache.pop(key, None)
            if prefixes:
                for descendant in [k for k in self._cache if k.startswith(prefixes)]:
                    del self._cache[descendant]
            evicted = before - len(self._cache)
        db = self._state_db
        if db is not None and missing_rels:
            project_key, _ = _normalize_project_key(project_root)
            self._remove_missing(db, project_key, missing_rels)
        return evicted

    @staticmethod
    def _remove_missing(db: Any, project_key: str, paths: list[str]) -> None:
        try:
            db.delete_project_symbols(project_key, rel_paths=paths, wait=False)
        except Exception:
            pass

    def clear(self) -> None:
        """清空全部缓存条目。"""
        with self._lock:
            self._invalidation_gen += 1
            self._cache.clear()

    def build_file_symbol_record(
        self,
        project_root: Path | str,
        rel_path: str,
        target: Path | None = None,
        *,
        include_signature: bool | None = None,
        populate_cache: bool = True,
    ) -> dict[str, Any] | None:
        """解析单文件并构造可安全落盘的符号记录字典（脱敏、无原始长 signature、>1MB 封顶标 truncated=1）。"""
        root_path = Path(project_root)
        norm_rel = _normalize_rel_path(rel_path)
        if not norm_rel:
            return None
        try:
            resolved = self._resolve_target(root_path, norm_rel, target)
            st = resolved.stat()
            cache_key = _normalize_cache_key(resolved)
            verified = (Path(os.path.realpath(root_path)), resolved, cache_key, st)
            records, _engine, _total_lines = self.get_file_symbols_with_meta(
                root_path,
                norm_rel,
                target=resolved,
                _verified=verified,
                _populate_cache=populate_cache,
            )
        except (BinaryFileError, PathEscapeError, OSError):
            return None

        mtime_ns = int(st.st_mtime_ns)
        file_size = int(st.st_size)
        truncated = 1 if (file_size > self._max_file_bytes or len(records) >= _MAX_STREAM_SYMBOLS) else 0
        use_sig = self._persist_signatures if include_signature is None else bool(include_signature)

        sym_rows: list[dict[str, Any]] = []
        for rec in records:
            safe_name = _safe_symbol_text(rec.name)
            if not safe_name:
                continue
            sym_rows.append({
                "name": safe_name,
                "name_norm": safe_name.lower(),
                "qualified_name": _safe_symbol_text(rec.qualified_name) or safe_name,
                "kind": _strip_control_chars(rec.kind).strip(),
                "start_line": int(rec.start_line),
                "end_line": int(rec.end_line),
                "signature_redacted": _sanitize_persisted_signature(rec.signature, include_signature=use_sig),
            })
        return {
            "rel_path": _strip_control_chars(norm_rel),
            "mtime_ns": mtime_ns,
            "size": file_size,
            "parser_ver": PARSER_VER,
            "truncated": truncated,
            "updated_at": time.time(),
            "symbols": sym_rows,
        }

    def persist_file_symbols(
        self,
        project_root: Path | str,
        rel_paths: Sequence[str],
        *,
        max_files_per_project: int = 20000,
        wait: bool = False,
        include_signature: bool | None = None,
    ) -> Any:
        """解析指定文件列表并批量写入绑定的 StateDB（未绑定 StateDB 时返回 0）。"""
        db = self._state_db
        if db is None:
            return 0
        project_key, real_root = _normalize_project_key(project_root)
        file_records: list[dict[str, Any]] = []
        missing_rels: list[str] = []
        for rel in rel_paths:
            norm_rel = _normalize_rel_path(str(rel))
            if not norm_rel:
                continue
            rec = self.build_file_symbol_record(
                real_root, norm_rel, include_signature=include_signature
            )
            if rec is not None:
                file_records.append(rec)
            else:
                try:
                    resolved = resolve_safe_path(real_root, norm_rel, root_is_real=True)
                    if not resolved.exists():
                        missing_rels.append(norm_rel)
                except (PathEscapeError, ValueError, OSError):
                    pass
        if missing_rels:
            self._remove_missing(db, project_key, missing_rels)
        if not file_records:
            return 0
        return db.upsert_file_symbols_batch(
            project_key,
            file_records,
            max_files_per_project=max_files_per_project,
            wait=wait,
        )

    def find_symbols(
        self,
        project_root: Path | str,
        pattern: str,
        kind: str = "",
        path_prefix: str = "",
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        """从持久化符号表检索符号并实时 stat 现算 _freshness（不阻塞现场全仓解析）。"""
        db = self._state_db
        if db is None:
            return []
        query = str(pattern or "").strip()
        if not query:
            return []

        project_key, real_root = _normalize_project_key(project_root)
        lim = max(1, min(int(limit), 200))
        rows = db.query_symbols(
            project_key, query, kind=kind, path_prefix=path_prefix, limit=min(200, lim + 10),
        )
        if not rows:
            return []

        # 单次查询内按 rel_path 缓存路径安全复核与 stat 结果，避免同文件多符号重复 stat
        # value: None 表示越界、敏感路径或大小写不敏感 FS 上规范大小写不匹配需过滤；("missing", 0, 0) 或 ("ok", mtime_ns, size)
        is_case_insensitive_fs = os.path.normcase("A") == "a"
        file_status_cache: dict[str, tuple[str, int, int] | None] = {}
        seen_dedup: set[tuple[str, str, str, str, int]] = set()
        results: list[dict[str, Any]] = []

        for row in rows:
            raw_rel = str(row.get("rel_path") or "")
            norm_rel = _normalize_rel_path(raw_rel)
            if not norm_rel:
                continue

            if norm_rel not in file_status_cache:
                file_status_cache[norm_rel] = _file_status(real_root, norm_rel, is_case_insensitive_fs)
            fstatus = file_status_cache[norm_rel]
            if fstatus is None:
                continue

            state_tag, live_mtime_ns, live_size = fstatus
            row_parser_ver = int(row.get("parser_ver") or 0)
            stored = (row_parser_ver, int(row.get("mtime_ns") or 0), int(row.get("size") or 0))
            freshness = "missing"
            if state_tag == "ok":
                freshness = "fresh" if stored == (PARSER_VER, live_mtime_ns, live_size) else "stale"

            safe_rel = _strip_control_chars(norm_rel)
            safe_name = _safe_symbol_text(str(row.get("name") or ""))
            safe_qname = _safe_symbol_text(str(row.get("qualified_name") or "")) or safe_name
            safe_kind = _strip_control_chars(str(row.get("kind") or "")).strip()
            safe_sig = _safe_symbol_text(str(row.get("signature_redacted") or ""))[:_MAX_PERSISTED_SIG_LEN]
            start_line = int(row.get("start_line") or 0)

            dedup_rel = os.path.normcase(safe_rel) if is_case_insensitive_fs else safe_rel
            dedup_key = (dedup_rel, safe_name, safe_qname, safe_kind, start_line)
            if dedup_key in seen_dedup:
                continue
            seen_dedup.add(dedup_key)

            results.append(
                {
                    "rel_path": safe_rel,
                    "name": safe_name,
                    "qualified_name": safe_qname,
                    "kind": safe_kind,
                    "start_line": start_line,
                    "end_line": int(row.get("end_line") or 0),
                    "signature_redacted": safe_sig,
                    "truncated": bool(row.get("truncated", 0)),
                    "parser_ver": row_parser_ver,
                    "_freshness": freshness,
                    "trust_level": "untrusted_project_data",
                }
            )
            if len(results) >= lim:
                break

        return results

    def stats(self) -> dict[str, int]:
        """返回当前缓存统计：cached_files、hits、misses。"""
        with self._lock:
            return {
                "cached_files": len(self._cache),
                "hits": self._hits,
                "misses": self._misses,
            }
