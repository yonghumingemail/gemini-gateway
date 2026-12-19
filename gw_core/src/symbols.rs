// === FILE: gw_core/src/symbols.rs ===
// 基于原生 tree-sitter 的多语言增量符号提取（支持 Python / C# / TypeScript / TSX / JavaScript / Rust / Go）。
// 已拍板决策：Python 类方法 kind 零转换直出 "method"，按 node.start_byte 字节切片提取签名，并返回 total_lines。

use std::cell::RefCell;
use tree_sitter::{Language, Node, Parser, Tree};

const MAX_SIG_CHARS: usize = 200;

thread_local! {
    static PARSER: RefCell<(Option<LangKind>, Parser)> = RefCell::new((None, Parser::new()));
}

/// 单个符号提取结果
#[derive(Debug, Clone)]
pub struct NativeSymbol {
    pub rel_path: String,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LangKind {
    Python,
    CSharp,
    TypeScript,
    Tsx,
    JavaScript,
    Rust,
    Go,
}

fn detect_lang(ext: &str) -> Option<LangKind> {
    match ext.to_ascii_lowercase().as_str() {
        ".py" => Some(LangKind::Python),
        ".cs" => Some(LangKind::CSharp),
        ".ts" => Some(LangKind::TypeScript),
        ".tsx" => Some(LangKind::Tsx),
        ".js" | ".jsx" | ".mjs" | ".cjs" => Some(LangKind::JavaScript),
        ".rs" => Some(LangKind::Rust),
        ".go" => Some(LangKind::Go),
        _ => None,
    }
}

fn load_language(kind: LangKind) -> Language {
    match kind {
        LangKind::Python => tree_sitter_python::LANGUAGE.into(),
        LangKind::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        LangKind::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        LangKind::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        LangKind::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        LangKind::Rust => tree_sitter_rust::LANGUAGE.into(),
        LangKind::Go => tree_sitter_go::LANGUAGE.into(),
    }
}

/// 统计源码总行数（与 Python str.splitlines() 语义一致）
pub fn count_lines(src: &[u8]) -> usize {
    if src.is_empty() {
        return 0;
    }
    let mut lines = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        let mut j = i;
        while j < src.len() && src[j] != b'\n' && src[j] != b'\r' {
            j += 1;
        }
        lines += 1;
        if j < src.len() {
            if src[j] == b'\r' && j + 1 < src.len() && src[j + 1] == b'\n' {
                i = j + 2;
            } else {
                i = j + 1;
            }
        } else {
            break;
        }
    }
    lines
}

/// 按 node.start_byte 切片提取首行签名，零全文件 splitlines 拷贝，截断至 200 字符
fn extract_signature(src: &[u8], node: Node<'_>) -> String {
    let start = node.start_byte().min(src.len());
    // 回溯到所在行首以包含修饰符/缩进后 trim，更贴近 Python _line_signature 语义
    let mut line_start = start;
    while line_start > 0 && src[line_start - 1] != b'\n' && src[line_start - 1] != b'\r' {
        line_start -= 1;
    }
    let mut line_end = start;
    while line_end < src.len() && src[line_end] != b'\n' && src[line_end] != b'\r' {
        line_end += 1;
    }
    let raw = String::from_utf8_lossy(&src[line_start..line_end]);
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_SIG_CHARS {
        trimmed.to_string()
    } else {
        trimmed.chars().take(MAX_SIG_CHARS).collect()
    }
}

fn node_text<'a>(src: &'a [u8], node: Node<'_>) -> &'a str {
    let s = node.start_byte().min(src.len());
    let e = node.end_byte().min(src.len());
    if s >= e {
        return "";
    }
    std::str::from_utf8(&src[s..e]).unwrap_or("").trim()
}

fn field_name<'a>(src: &'a [u8], node: Node<'_>) -> Option<&'a str> {
    if let Some(name_node) = node.child_by_field_name("name") {
        let t = node_text(src, name_node);
        if !t.is_empty() {
            return Some(t);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if matches!(
            child.kind(),
            "identifier" | "type_identifier" | "property_identifier" | "field_identifier"
        ) {
            let t = node_text(src, child);
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn push_symbol(
    out: &mut Vec<NativeSymbol>,
    rel_path: &str,
    src: &[u8],
    node: Node<'_>,
    name: &str,
    kind: &str,
    scope: &[String],
    sep: &str,
) {
    let qualified_name = if scope.is_empty() {
        name.to_string()
    } else {
        format!("{}{}{}", scope.join(sep), sep, name)
    };
    let start_line = node.start_position().row + 1;
    let end_line = (node.end_position().row + 1).max(start_line);
    let signature = extract_signature(src, node);
    out.push(NativeSymbol {
        rel_path: rel_path.to_string(),
        name: name.to_string(),
        qualified_name,
        kind: kind.to_string(),
        start_line,
        end_line,
        signature,
    });
}

enum PyAction<'a> {
    Enter { node: Node<'a>, in_class: bool },
    PopScope,
}

enum ScopedAction<'a> {
    Enter(Node<'a>),
    PopScope,
}

#[inline]
fn push_children_rev<'a, T>(
    node: Node<'a>,
    scratch: &mut Vec<Node<'a>>,
    stack: &mut Vec<T>,
    mut wrap: impl FnMut(Node<'a>) -> T,
) {
    scratch.clear();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        scratch.push(child);
    }
    for child in scratch.drain(..).rev() {
        stack.push(wrap(child));
    }
}

fn is_python_symbol_container(kind: &str) -> bool {
    matches!(
        kind,
        "module"
            | "block"
            | "decorated_definition"
            | "class_definition"
            | "function_definition"
            | "if_statement"
            | "elif_clause"
            | "else_clause"
            | "try_statement"
            | "except_clause"
            | "except_group_clause"
            | "finally_clause"
            | "with_statement"
            | "for_statement"
            | "while_statement"
            | "match_statement"
            | "case_clause"
            | "ERROR"
    )
}

fn visit_python(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    scope: &mut Vec<String>,
    out: &mut Vec<NativeSymbol>,
) {
    let mut stack: Vec<PyAction<'_>> = vec![PyAction::Enter {
        node: root,
        in_class: false,
    }];
    let mut scratch: Vec<Node<'_>> = Vec::new();

    while let Some(action) = stack.pop() {
        let (node, in_class) = match action {
            PyAction::PopScope => {
                scope.pop();
                continue;
            }
            PyAction::Enter { node, in_class } => (node, in_class),
        };
        if !node.is_named() {
            continue;
        }
        let nkind = node.kind();
        if !is_python_symbol_container(nkind) {
            continue;
        }

        match nkind {
            "class_definition" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "class", scope, ".");
                    scope.push(name.to_string());
                    stack.push(PyAction::PopScope);
                    scratch.clear();
                    let mut cursor = node.walk();
                    if cursor.goto_first_child() {
                        loop {
                            if cursor.field_name() == Some("body")
                                || cursor.node().kind() == "block"
                            {
                                scratch.push(cursor.node());
                            }
                            if !cursor.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    for child in scratch.drain(..).rev() {
                        stack.push(PyAction::Enter {
                            node: child,
                            in_class: true,
                        });
                    }
                    continue;
                }
            }
            "function_definition" => {
                if let Some(name) = field_name(src, node) {
                    // 已拍板决策：Python 类内方法 kind 零转换直出 "method"
                    let kind = if in_class { "method" } else { "func" };
                    push_symbol(out, rel_path, src, node, name, kind, scope, ".");
                    scope.push(name.to_string());
                    stack.push(PyAction::PopScope);
                    scratch.clear();
                    let mut cursor = node.walk();
                    if cursor.goto_first_child() {
                        loop {
                            if cursor.field_name() == Some("body")
                                || cursor.node().kind() == "block"
                            {
                                scratch.push(cursor.node());
                            }
                            if !cursor.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    for child in scratch.drain(..).rev() {
                        stack.push(PyAction::Enter {
                            node: child,
                            in_class: false,
                        });
                    }
                    continue;
                }
            }
            "decorated_definition" => {
                scratch.clear();
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    let ck = child.kind();
                    if ck == "class_definition" || ck == "function_definition" || ck == "ERROR" {
                        scratch.push(child);
                    }
                }
                for child in scratch.drain(..).rev() {
                    stack.push(PyAction::Enter {
                        node: child,
                        in_class,
                    });
                }
                continue;
            }
            _ => {}
        }

        push_children_rev(node, &mut scratch, &mut stack, |child| PyAction::Enter {
            node: child,
            in_class,
        });
    }
}

fn visit_csharp(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    scope: &mut Vec<String>,
    out: &mut Vec<NativeSymbol>,
) {
    let mut stack: Vec<ScopedAction<'_>> = vec![ScopedAction::Enter(root)];
    let mut scratch: Vec<Node<'_>> = Vec::new();

    while let Some(action) = stack.pop() {
        let node = match action {
            ScopedAction::PopScope => {
                scope.pop();
                continue;
            }
            ScopedAction::Enter(node) => node,
        };
        let nkind = node.kind();
        match nkind {
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let sym_kind = match nkind {
                    "class_declaration" => "class",
                    "struct_declaration" => "struct",
                    "interface_declaration" => "interface",
                    "enum_declaration" => "enum",
                    "record_declaration" => "record",
                    _ => "type",
                };
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, sym_kind, scope, ".");
                    scope.push(name.to_string());
                    stack.push(ScopedAction::PopScope);
                    push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
                    continue;
                }
            }
            "method_declaration" | "constructor_declaration" | "property_declaration" => {
                let sym_kind = if nkind == "constructor_declaration" {
                    "constructor"
                } else {
                    "method"
                };
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, sym_kind, scope, ".");
                    continue;
                }
            }
            _ => {}
        }

        push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
    }
}

fn visit_js_ts(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    scope: &mut Vec<String>,
    out: &mut Vec<NativeSymbol>,
) {
    let mut stack: Vec<ScopedAction<'_>> = vec![ScopedAction::Enter(root)];
    let mut scratch: Vec<Node<'_>> = Vec::new();

    while let Some(action) = stack.pop() {
        let node = match action {
            ScopedAction::PopScope => {
                scope.pop();
                continue;
            }
            ScopedAction::Enter(node) => node,
        };
        let nkind = node.kind();
        match nkind {
            "class_declaration" | "abstract_class_declaration" | "class" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "class", scope, ".");
                    scope.push(name.to_string());
                    stack.push(ScopedAction::PopScope);
                    push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
                    continue;
                }
            }
            "interface_declaration" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "interface", scope, ".");
                    continue;
                }
            }
            "type_alias_declaration" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "type", scope, ".");
                    continue;
                }
            }
            "enum_declaration" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "enum", scope, ".");
                    continue;
                }
            }
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "func", scope, ".");
                    continue;
                }
            }
            "method_definition" | "method_signature" => {
                if let Some(name) = field_name(src, node) {
                    let kind = if name == "constructor" {
                        "constructor"
                    } else {
                        "method"
                    };
                    push_symbol(out, rel_path, src, node, name, kind, scope, ".");
                    continue;
                }
            }
            _ => {}
        }

        push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
    }
}

fn visit_rust(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    scope: &mut Vec<String>,
    out: &mut Vec<NativeSymbol>,
) {
    let mut stack: Vec<ScopedAction<'_>> = vec![ScopedAction::Enter(root)];
    let mut scratch: Vec<Node<'_>> = Vec::new();

    while let Some(action) = stack.pop() {
        let node = match action {
            ScopedAction::PopScope => {
                scope.pop();
                continue;
            }
            ScopedAction::Enter(node) => node,
        };
        let nkind = node.kind();
        match nkind {
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "mod_item" => {
                let sym_kind = match nkind {
                    "struct_item" => "struct",
                    "enum_item" => "enum",
                    "trait_item" => "trait",
                    "type_item" => "type",
                    "mod_item" => "module",
                    _ => "type",
                };
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, sym_kind, scope, "::");
                    if nkind == "trait_item" || nkind == "mod_item" {
                        scope.push(name.to_string());
                        stack.push(ScopedAction::PopScope);
                        push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
                    }
                    continue;
                }
            }
            "impl_item" => {
                let impl_type = node
                    .child_by_field_name("type")
                    .map(|t| node_text(src, t))
                    .filter(|s| !s.is_empty());
                if let Some(ty) = impl_type {
                    // 去除泛型参数以保持干净的 Type::method 命名
                    let clean_ty = ty.split('<').next().unwrap_or(ty).trim();
                    scope.push(clean_ty.to_string());
                    stack.push(ScopedAction::PopScope);
                    push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
                    continue;
                }
            }
            "function_item" | "function_signature_item" => {
                if let Some(name) = field_name(src, node) {
                    let kind = if scope.is_empty() { "func" } else { "method" };
                    push_symbol(out, rel_path, src, node, name, kind, scope, "::");
                    continue;
                }
            }
            _ => {}
        }

        push_children_rev(node, &mut scratch, &mut stack, ScopedAction::Enter);
    }
}

fn visit_go(
    root: Node<'_>,
    src: &[u8],
    rel_path: &str,
    out: &mut Vec<NativeSymbol>,
) {
    let mut stack: Vec<Node<'_>> = vec![root];
    let mut scratch: Vec<Node<'_>> = Vec::new();

    while let Some(node) = stack.pop() {
        match node.kind() {
            "function_declaration" => {
                if let Some(name) = field_name(src, node) {
                    push_symbol(out, rel_path, src, node, name, "func", &[], ".");
                    continue;
                }
            }
            "method_declaration" => {
                if let Some(name) = field_name(src, node) {
                    let mut scope: Vec<String> = Vec::new();
                    if let Some(recv) = node.child_by_field_name("receiver") {
                        let raw = node_text(src, recv);
                        if let Some(last) =
                            raw.trim_matches(|c| c == '(' || c == ')').split_whitespace().last()
                        {
                            let clean = last.trim_start_matches('*');
                            if !clean.is_empty() {
                                scope.push(clean.to_string());
                            }
                        }
                    }
                    push_symbol(out, rel_path, src, node, name, "method", &scope, ".");
                    continue;
                }
            }
            "type_spec" => {
                if let Some(name) = field_name(src, node) {
                    let sym_kind = node
                        .child_by_field_name("type")
                        .map(|t| match t.kind() {
                            "struct_type" => "struct",
                            "interface_type" => "interface",
                            _ => "type",
                        })
                        .unwrap_or("type");
                    push_symbol(out, rel_path, src, node, name, sym_kind, &[], ".");
                    continue;
                }
            }
            _ => {}
        }

        push_children_rev(node, &mut scratch, &mut stack, |child| child);
    }
}

/// 解析源码并提取符号列表 + total_lines；不支持的扩展名返回 None 以便上层回退
pub fn extract_symbols_native(
    raw_bytes: &[u8],
    ext: &str,
    rel_path: &str,
) -> Result<Option<(Vec<NativeSymbol>, usize)>, String> {
    let lang_kind = match detect_lang(ext) {
        Some(k) => k,
        None => return Ok(None),
    };

    // 剥离 UTF-8 BOM
    let src = raw_bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw_bytes);
    let total_lines = count_lines(src);

    let tree = PARSER.with(|cell| -> Result<Tree, String> {
        let mut guard = cell.borrow_mut();
        let (cached_lang, parser) = &mut *guard;
        if *cached_lang != Some(lang_kind) {
            parser
                .set_language(&load_language(lang_kind))
                .map_err(|e| format!("设置 tree-sitter 语言失败: {e}"))?;
            *cached_lang = Some(lang_kind);
        }
        parser.reset();
        parser
            .parse(src, None)
            .ok_or_else(|| "tree-sitter 解析返回空树".to_string())
    })?;

    let mut symbols: Vec<NativeSymbol> = Vec::new();
    let mut scope: Vec<String> = Vec::new();
    let root = tree.root_node();

    match lang_kind {
        LangKind::Python => visit_python(root, src, rel_path, &mut scope, &mut symbols),
        LangKind::CSharp => visit_csharp(root, src, rel_path, &mut scope, &mut symbols),
        LangKind::TypeScript | LangKind::Tsx | LangKind::JavaScript => {
            visit_js_ts(root, src, rel_path, &mut scope, &mut symbols)
        }
        LangKind::Rust => visit_rust(root, src, rel_path, &mut scope, &mut symbols),
        LangKind::Go => visit_go(root, src, rel_path, &mut symbols),
    }

    Ok(Some((symbols, total_lines)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thread_local_parser_reuse_and_language_switch() {
        let py = b"class Svc:\n    def run(self):\n        return 1\n";
        let (py_syms, py_lines) = extract_symbols_native(py, ".py", "svc.py")
            .unwrap()
            .unwrap();
        assert_eq!(py_lines, 3);
        assert!(py_syms
            .iter()
            .any(|s| s.qualified_name == "Svc.run" && s.kind == "method"));

        let rs = b"pub struct Foo;\nimpl Foo { pub fn bar(&self) {} }\n";
        let (rs_syms, rs_lines) = extract_symbols_native(rs, ".rs", "foo.rs")
            .unwrap()
            .unwrap();
        assert_eq!(rs_lines, 2);
        assert!(rs_syms
            .iter()
            .any(|s| s.qualified_name == "Foo::bar" && s.kind == "method"));

        // 再次切回 Python 确认 parser.reset() 正常工作
        let (py_syms2, _) = extract_symbols_native(py, ".py", "svc.py")
            .unwrap()
            .unwrap();
        assert_eq!(py_syms2.len(), py_syms.len());
    }
}
