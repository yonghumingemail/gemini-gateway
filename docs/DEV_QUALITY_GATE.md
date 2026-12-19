# 开发质量门禁

在仓库根目录选择与改动对应的测试。以下命令不发布印记，不操作现网；需要 Node.js 的行为测试应安装 Node.js 并放入 PATH。公开源码的测试入口与完整开发仓的区别见[贡献指南](../CONTRIBUTING.md)。

### 公开源码仓（不含完整开发仓的检查脚本和扩展）

通过公开测试运行器按文件筛选。运行器会排除依赖私有资产的用例，保留同文件内的公开检查；不要用 `unittest` 直接跑混合模块。

```powershell
.\.venv\Scripts\python.exe -B scripts/run_public_tests.py --pattern test_architecture_guards.py -v
.\.venv\Scripts\python.exe -B scripts/run_public_tests.py --pattern test_doc_consistency.py -v
.\.venv\Scripts\python.exe -B scripts/run_public_tests.py --pattern test_wave4_admin_spa.py -v
```

按改动替换 `--pattern` 后的文件名；去掉该参数可运行完整公开测试集。

### 完整开发仓（包含私有检查脚本和扩展）

可直接用 `unittest` 选测：

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_architecture_guards tests.test_doc_consistency tests.test_mcp_contract_consistency
.\.venv\Scripts\python.exe -m unittest tests.test_quality_gates tests.test_wave4_admin_spa
.\.venv\Scripts\python.exe -B -m unittest tests.test_web_fs_access tests.test_web_fs_tools tests.test_admin_web_fs_access tests.test_admin_v2_f4_settings tests.test_admin_route_guards tests.test_wave2_coldstart_wiring
```

## 防线 1：运行行为，不检查注释

用 `tests/helpers/node_vm_harness.py`、`tests/helpers/dom_shim.js` 执行真实模块或用 Node 自带测试器执行扩展。`tests/test_quality_gates.py` 检查静态字符串伪测试、缺 Node 静默通过和危险 DOM 用法。结构禁令可以静态检查，但按钮、异步回调和状态变化要走实际操作。

## 防线 2：交互边界

脚本能检查测试写法，不能替你选中有业务意义的反例。改界面时按下表挑选受影响的交互，并断言最终可见状态和实际调用次数。

| 边界 | 能揭露什么错误 |
|---|---|
| 空态与首次状态 | 从有数据切到空项目后，旧结果或旧授权仍可点击 |
| 竞态与取消 | 切通道后旧响应迟到，覆盖当前选择 |
| 错误与降级 | 接口失败或回执不完整，界面仍报成功 |
| 持久化与联动 | 刷新后设置丢失，其他组件未收到变化 |
| 输入与权限 | 同名目录已改绑，旧页面仍向新目录授写；父项目可写却把执行权限也传给了子项目 |

## 防线 3：同一份契约

管理端的共享样例放在 [admin_api_contracts.json](../tests/fixtures/admin_api_contracts.json)。服务端用真实路由核对响应，前端把同一样例送入界面；只有样例不能证明状态真的改变。参考 `tests/test_wave4_admin_spa.py` 和 `tests/test_admin_web_fs_access.py`。

工具名和参数分别见 `tests/test_doc_consistency.py`、`tests/test_mcp_contract_consistency.py`。接口变更时核对具体通道和注册条件，不在多份文档里同步维护数量、签名和版本号。

项目权限变更要在临时目录中核对两个通道的 `tools/list`、未登记项目的返回值、实际写入结果和管理台显示的六项能力。覆盖根目录改绑、同名前缀目录、嵌套项目、旧名单迁移和重复提交，不能只断言接口返回成功。

## 防线 4：让错误版本先失败

修复竞态时，在旧实现上复现同一交接点，再用相同输入验证修复。例：`tests/test_personal_gateway_update.py` 在释放作业槽与终态回调之间探测，确认任一通道仍忙都不能停机，回调完成才恢复空闲。模拟通过不能替代真实进程切换或浏览器加载证据。

架构边界由 `tests/test_architecture_guards.py` 检查。原生构建看 `native_build.py`，覆盖率与改动行检查分别见 `scripts/run_coverage.py`、`scripts/check_diff_guard_coverage.py`。Wave 1、Wave 5 和回环测试的历史测量结果仅保留在完整开发仓的 docs/baselines/ 目录中，不代表当前性能或固定阈值。


## Rust 开发缓存与临时验收收尾

日用源码仓保留正在加载的 `.venv` / `gw_core.pyd`、常用 `release` 与活跃调试的 `debug` 缓存。不因前端、文档或纯 Python 改动额外建 Rust 目标；确实依赖原生行为的测试仍须使用通过 `native_build.py --check` 的构件。不要每次运行 `cargo clean`，也不要给所有并行工作树设置同一个全局 `CARGO_TARGET_DIR`。

需要原生独立验收的任务在自己的 checkout 中按现有流程构建；同一任务重试复用该工作树的缓存，不再复制新的工作树。按阶段做一次收尾：

1. 先记录 checkout、任务创建的缓存位置、源码/产物指纹和验收日志；需要回滚的成品和未提交补丁不要当缓存删。
2. 失败待复验、有进程占用、来源不明或与其他任务共享的目录先保留。对于已完成且确认独占的临时任务，才回收它自行生成的 `gw_core/target`、`native-host/gw_host_rs/target` 和它**自己创建**的临时 `.venv`；不要清主仓、用户级 Cargo/uv 缓存、源码或运行中的组件。移到同一卷的恢复目录不等于释放空间。
3. 在**完整开发仓**，用 scripts 目录中的 audit_rust_worktree.ps1 只读盘点：指定 `-Checkout`，完结任务再传 `-FinishedTask`；只有临时 venv 属于该任务才传 `-TaskOwnsVenv`。退出 0 表示检查通过，1 表示仍有默认路径（不代表可删），2 表示有自定义 Cargo target 要另查。盘点主仓时省略两个开关，常驻缓存存在不是错误。

**公开源码仓不分发上述辅助脚本**。在 PowerShell 用下面的等价检查核对完结任务；只查看指定 checkout 的默认路径，不递归、不删除、不访问自定义 target。先替换示例路径并核对临时 venv 的所属任务：

```powershell
$checkout = 'C:\work\my-task-worktree'
$taskOwnsVenv = $false   # 临时 .venv 由这个任务创建时才改为 $true
if (-not (Test-Path -LiteralPath (Join-Path $checkout 'gw_core/Cargo.toml') -PathType Leaf)) {
    throw "Not a Gateway source checkout: $checkout"
}
$paths = @('gw_core/target', 'native-host/gw_host_rs/target')
if ($taskOwnsVenv) { $paths += '.venv' }
$remaining = @($paths | Where-Object { Test-Path -LiteralPath (Join-Path $checkout $_) })
$remaining
$status = if ($env:CARGO_TARGET_DIR -or $env:CARGO_BUILD_TARGET_DIR) { 2 } elseif ($remaining.Count) { 1 } else { 0 }
"Finished-task status: $status"
```

这里输出状态值而不关闭当前 PowerShell，0 / 1 / 2 的含义与完整仓脚本的完结模式一致。Cargo 配置文件、命令行覆盖和其他外部路径不在默认路径检查范围，需按实际构建设置核对。验证防膨胀分两层：相同源码和构件连续正常启动两次都不应触发新编译（见[本地开发设置](../CONTRIBUTING.md#local-setup)）；连续完成两个临时任务后，收尾清单里不应新增无人负责的任务缓存。已登记的失败复验留存单列，不按日期自动清理。
