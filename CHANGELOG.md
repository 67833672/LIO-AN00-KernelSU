# 更新日志

> LY提权（原「一键Root」）· 包名 `com.lio.oneroot` · 仅 LIO-AN00 / HarmonyOS 4.2.0.136 / 内核 5.10.43

## v9.19（versionCode 46）— 2026-12-27

- 方案选择弹框去掉正文说明（方案一：… / 方案二：… 那两行），只留标题 + 按钮「方案一」「方案二」「取消」
- 构建：8,369,200 B，sha256 `f13981761ac76836…`（正式）/ `a1f1ac1a3c810726…`（调试包）；dex 类数 168
## v9.18（versionCode 45）— 2026-12-27

- 删掉「方案战绩」统计（界面行/字段/方法/记账/statAttempted）；保留按钮「方案一」「方案二」与 filesDir 缓存修复
- 构建：8,369,200 B，sha256 `14e14e86a660fd86…`（正式）/ `b472a6b675ccf449…`（调试包，已装机）；dex 类数 168
- A/B 续测到每方案 3 成功：方案一 7 次尝试 3 成功（43%），方案二 12 次尝试 3 成功（25%）
## v9.17（versionCode 44）— 2026-12-27

- 修 v9.16 实测抓到的锁死：diag-w 线程死在 ContextImpl.getFilesDir() 的 access() 里把锁带走 → worker 卡在 savePlanStats→getFilesDir（线程 dump 实锤 waiting to lock held by thread 5 = diag-w）→ 战绩/成功日志丢。改：启动缓存 filesDirCache，11 处 getFilesDir() → filesDirPath()
- 构建：8,369,200 B，sha256 `260aad58989e61de23b62284669bd12dcf2dd981b6d687d1173d07e5707cb058`（正式）/ `f0bc570c9eff6cb7280d7b3126cf57e45f39f0fe24bf2a56f10a0049be709920`（调试包，已装机）；dex 类数 169

## v9.16（versionCode 43）— 2026-12-27

- 方案选择按钮只留「方案一」「方案二」（去后缀）；新增「方案战绩」持久化统计（files/plan_stats.txt，界面显示一行；只统计真正开打的发；[统计] 日志）
- 12:11 场实测方案一成功但战绩/成功日志丢了 → 线程 dump 定位到 getFilesDir 锁死（见 v9.17）
- 构建：8,369,200 B，sha256 `1cbe230d46e32448c92e7cb1f68e3b7ecac566a6b68271bb6c1d6d9a74b1efa6`（正式）/ `1463f380d1eee53b299cd3182b201ca885548beff1be92f758feeaeb6d7832e1`（调试包）；dex 类数 169
## v9.15（versionCode 42）— 2026-12-27

- 双方案：方案一 cve.so（自研 repro 2345984B）/ 方案二 cve2.so（华子同款 2427224B）都内置；点【一键提权】先弹界面内覆盖层「选择提权方案」→ 选完才跑；S2 的 LD_PRELOAD 按方案选 cve.so / cve2.so
- PAYLOAD_FILES/SIZES 加 cve2.so、PAYLOAD_VER 8.8→8.9、预铺检查/cp 清单/部署校验（10 个文件）同步
- 实测（adb 驱动 v9.15-dbg）：方案一 12:00:50 成功；方案二 12:03:46 成功；取消分支正常；KSU 已在线时跳过
- 构建：8,369,200 B，sha256 `cc6a0adedb13b4c285eedd0cd2247746a3286103b2292828104f14b1f2f5b81b`（正式）/ `e4ff434e0a028190f6b5d244fc16d4d24ef3c86d6e611f7c21dd252ad85ac710`（调试包，已装机）；dex 类数 168
- A/B：repro 2/6（33%）vs 华子 1/6（17%），无显著差别；单轮 25~33%，80% 只能多轮重启重试

## v9.14（versionCode 41）— 2026-12-27

- 失败确认重启弹框 +【重启】确认框 全弃系统 AlertDialog → 改主界面内覆盖层（普通 View 按钮，挂 android.R.id.content）+ onBackPressed 取消
- 原因：系统 AlertDialog 本机触摸异常（v9.13 全屏也点不动）
- 构建：7,345,140 B，sha256 `bd1741dfa7cd542fcd467d55ff685c3e9c08ab4ff7fae8082ede6ec0ba9b5610`（正式）/ `5c0cecdc3400c01c191f4cd7d72438cb2cac50132a15d54d1593efcc195bdbbf`（调试包）；dex 类数 165

## v9.13（versionCode 40）— 2026-12-27

- 失败悬浮框改全屏 AlertDialog（setLayout MATCH_PARENT）—— 实测：不再 onCancel 但按钮 onClick 无响应 → 弃用，v9.14 改覆盖层
- dex 类数 165
## v9.12（versionCode 39）— 2026-12-27

- 失败后不再自动重启：改「需要重启手机」悬浮框 →【重启】→「确认重启」→【确认重启】/【取消】→ 确认后 5 秒倒计时 → doReboot（通道不变 Shizuku shell → su）。不点确认不重启；弹窗异常只记日志；rebootPromptOn 全分支复位
- 构建：7,341,044 B，sha256 `e20ed576bd4f13f00d75746b924cee80839fc8ff2a979fca657f7c936af79484`（正式）/ `97a006c71851a19d1d5221b02546b20229c7c2cfaf5f054fdffadb247a6bd2cf`（debuggable 调试包，已装机）；dex 类数 165
- 10:33 场事故：exploit 跑到 pi_cleanup 后内核自己崩了（10:34:08 重启），app 没调重启；与 10:16/10:26 的 E-S2-CFI 不同阶段
## v9.11（versionCode 38）— 2026-12-27

- 09:56 卡在「验证 root」复盘：exploit 成功（18.27s）+ hu relay uid=0（step4 完成）后，`syncDiag()` 里 `getExternalFilesDir(null)` 走 FUSE 不返回 → worker 永久阻塞（界面 75%）；同时 diag-w 写盘线程没了（diag.log 停在 09:57:04.256）。与 09:07 同源：hvc3 permissive 之后 APP 访问外部存储卡死。修：diag.log 改写到 APP 内部存储；`extFilesPath()` 启动缓存，流程不再实时调 getExternalFilesDir；`syncDiag` 改独立线程 fire-and-forget（zdeploy 推）；`autoSaveRunLog` 放独立线程；`saveToUserDir` 不再由 APP 直写 /sdcard；加 45s 无日志看门狗提示；写线程没了会自动重启（队列>500）
- 本地构建（最终）：7,341,044 B，sha256 `9d0b1daa96761d24a51fdcd653a1e5c5a0a9c4b3ad72f4a2f228ad3e28cf1ad5`；返工 2 次：① 首建 d8 漏打 lib/*.jar 里的 rikka.shizuku 类 → 启动 ClassNotFoundException 闪退（补：d8 输入 = classes.jar + api-classes.jar + prov-classes.jar + annotation.jar，dex 类数 65→162）② syncDiag 加并发守卫 diagSyncBusy
- 10:16 / 10:26 两场均为 E-S2-CFI（已从内部 diag.log 读出，debuggable 调试包 + run-as）：cfi probe SET_NAME=-1/25 (ENOTTY)、dirty=0、cfi restore failed: misc_fops left patched → exploit failed after 1 attempt rc=255 —— 与 12-26 22:37 同款（exploit 自身概率性失败，非 ashmem 残留）。10:16 弹窗后被点了【取消】（10:16:30.781 已取消自动重启）→ 10:17:04 长按硬重启（日志清零）；10:26 弹窗 10s → 10:27:07.186 自动重启（通道 = Shizuku shell → reboot）→ 10:27:23 开机 ✓
- 新增 `docs/踩坑史-改动前必读.md`（历次坑汇总，改动前先读）

## v9.10（versionCode 37）— 2026-12-27

- 09:47 黑屏重启复盘：exploit 的 slide boot_id 补丁把内核 boot_id 改写成指针形状（2fbeb882… → b8be94aa-e9ff-ffff-…）→ `triedThisBoot()` 对不上、hu 也死了、门禁又没查 loadHung → 同一脏开机（刚 init_module 自旋过）里又跑了一遍 exploit → rootsvc 阶段黑屏重启。修：新增 `bootKey()`（墙钟−elapsedRealtime=开机时刻/10）取代 boot_id 做标记；门禁加 `loadHungThisBoot()`
- 本地构建：7,341,044 B，sha256 `2d06e15a03a4ffa872e0bfcaedb513aefb58e4b0f9f5801a41189857bd7d8d18`
## v9.9（versionCode 36）— 2026-12-27

- 09:29 卡加载 ko 复盘：init_module 在内核里自旋（`[load_ko_lio_tas]` R 状态烧 CPU，非 app bug；Shizuku 通道也会中招）。app 侧修：`lrc==-98` 与 `-99` 同等当挂死走 `E-KSU-TIMEOUT` + `markLoadHung`；zsh2 拿不到 /proc/modules 时改用 app 域 `sh2` 再判；挂死时补记 `/data/local/tmp/loader_steps`
- 本地构建：7,341,044 B，sha256 `782fad4372f4c6077a7372431145e6f8ec674d7942669edca0e8adf4a2af4c66`
## v9.8（versionCode 35）— 2026-12-27

- 修假死病灶：`say()` 在 `synchronized(diagAll)` 里做 diag.log 写盘 + `fd.sync()` —— 09:07 那场写盘卡住持锁，s2 回显线程 / 800ms 轮询线程全等锁假死（界面停 68%「rootsvc 阶段」，而 exp.log 显示 exploit 已成功 completed + hu deploy）。改为锁里只做内存 append，写盘由独立 `diag-w` 线程走 `LinkedBlockingQueue`（封顶 50000）异步做，业务线程永不阻塞
- 本地构建：7,341,044 B，sha256 `f83d38373890eb75671c4eec063fb1431d8ee0e44810c9170059cf79691424dc`
## v9.7（versionCode 34）— 2026-12-27

- 修 CFI 误判：exploit 内部重试后 CFI 成功（cfi write ret=35）但日志里有早期 cfi stage failed → 旧 grep -c 误杀。改看最后一次 CFI 事件（grep -E 'cfi stage failed|cfi write ret=' | tail -1）
- 本地构建：7,341,044 B，sha256 `2313f263b4002549149438dc883b0be27152e09666a8e236a8511105eb441152`

## v9.6（versionCode 33）— 2026-12-27

- 开机冷却 60s → 40s；失败自动重启弹窗倒计时 5s → 10s
- 修：exploit completed 后 hu relay 就绪等待 —— hu -c id 改轮询（每 800ms，最多 16s），修 08:38 那场 E-ROOT-VERIFY 误判
- 本地未发布构建：7,336,948 B，sha256 `d316b23ff45f2a7f0c20bd7d67eb1f9aacea7b8369320b9304cf9486b8cec7ff`

## v9.5（versionCode 32）— 2026-12-26

- 清残留：`ensurePayload()` 里删掉老版本留在 `payload/` 的 `.attempt_boot_id`；`refreshStat()` 的 `sh2` 改走 `sh2Raw`（不再刷 `[cmd:sh2]` 日志噪音）
- 冲突检查：方法/字段无重名；无旧引用残留（E-BOOT-HUNG / doKsuLocal / 通道优先级 均 0）
- 本地未发布构建：7,336,948 B，sha256 `581bf35284a37863a552e740fc2cc4a80dc5fdb27e8a9d1f8b3dc4f6d7a1ffc2`

## v9.4（versionCode 31）— 2026-12-26

- 深度审查修复：`.attempt_boot_id` 从 payload/ 挪到 `getFilesDir()` 根目录（不被 `ensurePayload` 的 `delTree(pl)` 顺带清掉）；界面日志 TextView 超 15 万字符砍最旧一半；启动日志两行过时文案（「通道优先级: hu relay > su > Shizuku > exploit」→「唯一通道 = Shizuku shell 域」）
- 本地未发布构建：7,336,948 B，sha256 `7d0a7126742b385e23f9d193ac8d7720c8ba2678c3f78fdd53254c15b7fd0897`

## v9.3（versionCode 30）— 2026-12-26

- 修 `sh2` 可能永久卡死：reader 线程超时 + `waitFor(1500ms)` 兜底（老实现 `readLine()` 阻塞没超时）
- 修 `runPb`（`sh` 用）收尾 `waitFor` 无上限 → `waitFor(1500ms)`，超时 `destroyForcibly` 返回 -99
- 病态日志防膨胀：`diagAll` 超 2,000,000 字符砍最旧一半；`diag.log` 超 8MB 轮转 `diag.log.old`
- 本地未发布构建：7,336,948 B，sha256 `b9b11f1f525bf76eabd04b0fcb631669b39d1992d15bb50c068c5f85ee458900`

## v9.2（versionCode 29）— 2026-12-26

- 自动重启前先弹窗提示：`autoRebootAfterFail` 改成 AlertDialog「需要重启手机」→ 显示错误码 + 原因，[立即重启] / [取消]，不操作 5 秒倒计时自动重启；弹窗失败兜底直接重启
- 影响 `fail(..., reboot=true)` 的全部失败（E-NOT-CLEAN / E-S2-CFI / E-S2-TIMEOUT / E-S2-PANIC / E-S2-STUCK / E-S2-EX / E-ROOT-VERIFY / E-KSU-SLIDE / E-KSU-CFI / E-KSU-TIMEOUT / E-KSU-LOAD）
- 本地未发布构建：7,336,948 B，sha256 `3ab6c5143dc86fbc2eeb26473d4f8296dae91dea6f0e6c3bd8a1ec93df4b94a5`

## v9.1（versionCode 28）— 2026-12-26

- 病态式日志：命令进出（`[cmd:sh]` / `[cmd:sh2]` / `[cmd:zsh]` / `[cmd:zsh2]` + 耗时 + 输出 `[out:*]`）、`[step]` 状态变化、`[env]` 环境快照（APP/机型/内核/boot_id/Shizuku/getprop/modules/kptr_restrict/管理器 uid/payloadBad/tmp/ashmem/hagisk_dev/data-adb/SELinux/payload 清单）全写进日志
- APK 暂不提供：仓库已删掉 `apk/LY提权-v9.0.apk`，等修好再放
- 本地未发布构建：7,336,948 B，sha256 `2939ca1e80728772bbc6b1be1449596ea1327e5426a7737c3281f331f9596473`

## v9.0（versionCode 27）— 2026-12-26

- **减法重构**：单通道（只走 Shizuku shell 域）+ 状态快照门禁 + 统一失败出口
- 删掉 app 域 exploit 兜底、`doKsuLocal`（app 域 hu 通道）、`probeTracefs`、`shEnv`；Shizuku 不在/未授权 → `E-SHIZUKU` 提示激活
- `doRootInner` 开头打状态快照 `[snap] boot=… 开机=…s Shizuku=… ksu=… hu=… su=… 本次开机已试过=… /dev/ashmem=n`
- 门禁：本次开机试过（`.attempt_boot_id` 记 boot_id）/ hu 残留 / ksu 半截 → `E-NOT-CLEAN` 自动重启；已在线（ksu+su uid=0）→ 只 ksuVerifyOnly；开机 <60s 先冷却
- 新增统一失败出口 `fail(svc, step, code, msg, ui, reboot)`：所有失败分支改走它；失败表见 `docs/更新日志-v9.0.txt`
- 保留 v8.9/v8.10 修复：exploit completed 即走、Shizuku 优先、zsh2 waitFor 超时、致命失败自动重启
- APK 7,332,852 B，sha256 `d24fca236382a63ec5112f2cdeb5b6aaa70b4e2d8e7f40332cccd312d03f5c28`

## v8.11（versionCode 26）— 2026-12-26

- 清残留：每次 Shizuku 部署后 `rm -f /data/local/tmp/cve-exp64-*` —— 以前每跑一发 exploit 都会留一个 2.1MB 的 `cve-exp64-<pid>-1`，从没清过
- 排查记录：`/dev/ashmem<uuid>` 旧节点会让 exploit 的 ashmem fallback 扫描选错节点 → CFI probe ENOTTY（见 `docs/更新日志-v8.11.txt`）
- 签名不变（CN=oneroot），可直接覆盖安装；payload 未动（PAYLOAD_VER 仍 8.8）
- APK 7,336,948 B，sha256 `81a33d742c995e5eccd40762e0cd9f8f5fb38b2de4e6daebe0c29688d2a15bf2`

## v8.10（versionCode 25）— 2026-12-26

- 致命失败后自动重启：`E-S2-CFI`（CFI 失败）/ `E-S2-TIMEOUT`（exploit 超时）/ `E-ROOT-VERIFY` / `E-KSU-CFI` / `E-KSU-TIMEOUT`（加载 ko 超时）→ 自动走【重启】通道，开机后重新激活 Shizuku 再点【一键提权】（不用再手动长按电源键）
- `zsh2` 的 `rp.waitFor()` 加 3s 超时：之前 reader 结束后 waitFor 无超时，回执卡住会让 zsh2 永远不返回（界面干等）
- 签名不变（CN=oneroot），可直接覆盖安装
- APK 7,336,948 B，sha256 `5410a60cf931b5988f881e50966363cd57d87ad94f5893f9995cd903156a1ad2`（暂未真机验证）

## v8.9（versionCode 24）— 2026-12-26

- 修「exploit 已跑完但界面停在 68% 干等」：等待循环里 exp.log 出现 `exploit completed` 就立刻跳出，不再等 Shizuku 命令返回（残留子进程占着 stdout，等不到 EOF）
- 修「init_module 卡死」：只要 Shizuku 在线，KSU 激活一律走 Shizuku shell 通道（`doKsuShizuku`，历史 4/4 成功）；只有 Shizuku 不在 / shell 域 payload 不全才退回 app 域 hu 通道（`doKsuLocal`，历史 5 次里 3 次卡 init_module）
- APK 7,336,948 B，sha256 `432bf2b39f5a9bbccb029bfb1452a4ba9adc3c304913b0ec04044716ade23683`

## v8.8（versionCode 23）— 2026-12-26

- 修 exp.log 路径：exploit 实际写在 `/data/local/tmp/exp.log`（TMPDIR），之前读 `WD/exp.log` 永远读不到 → 进度解析、`/sdcard/OneRoot/exp.log` 都没生效；现在统一用 `EXP_LOG` 常量
- 删掉 v8.7 的 `E-HU-DEPLOY` 误判（`hu deploy ok=0` 其实是成功，hu 之后照样 uid=0；而且它 grep 的也是错路径）
- 修「exploit 超时 / CFI 失败后还继续跑」：`E-S2-TIMEOUT` / `E-S2-EX` 直接失败返回；新增 `E-S2-CFI`（exp.log 含 `cfi stage failed`）直接失败返回，不再继续 KSU 激活
- 新增部署校验：9 个 payload 文件大小逐个核对（`E-S1-DEPLOY`）+ 可执行权限（`E-S1-PERM`）；内部 / 外部 payload 同样校验（`payloadBad`），缺 / 不对自动重解压
- 新增 KSU 安装校验：`/data/adb/su`、`/data/adb/ksu/bin/ksud` 可执行 + `ksud --self-check` 有 `version=`（`E-KSU-INSTALL`）
- 【重启】按钮：① Shizuku shell（`reboot`）→ ② su，不再走 hu relay（`hu -c reboot` 会冻住系统）
- `PAYLOAD_VER` 8.0 → 8.8：升级首跑 delTree 清掉旧版内部弹药残留，再按新清单解压
- 签名不变（沿用 v8.7 的 CN=oneroot 证书），可直接覆盖安装
- APK 7,336,948 B，sha256 `556bb44fbe2c0bced0b8556f2a0e1f708c16bf8172664022e11b451b55713e60`

## v8.7（versionCode 22）— 2026-12-26

- 修「加载 kernelsu.ko 卡死后再点继续卡」：loader 60s 超时（`E-KSU-TIMEOUT`）后按当前 `boot_id` 记标记，同一次开机再点【一键提权】直接报 `E-BOOT-HUNG` 拒绝，提示重启手机后再试；加载成功自动清标记
- 修「exploit 成功但 hu 转发器没铺成」：检测 `exp.log` 里的 `hu deploy ok=0`，发现即报 `E-HU-DEPLOY` 中止，不再往下加载 ko
- 收尾把 SELinux 从 permissive 恢复 Enforcing（`echo 1 > /sys/fs/selinux/enforce`），恢复后复验 `su -c id`，失败自动回退 permissive
- 更换签名证书（新证书 SHA-256 `0dd73c9a16028bf62b29e6592f56fda2fe534ccecc08792632eb986525429d7f`，旧版 v8.6 及以前需先卸载）；`LYJ_SIG_SHA256` 同步更新
- `docs/更新日志-v8.7.txt` 新增；README / 使用说明补充了超时、hu 部署失败、划后台、`sig_enforce` 误报等已知问题说明
- APK 7,332,852 B，sha256 `7a1ca5e0ce1e3aa4a44ddbfc7cdc54f50ae53fce1e79aa9968b22c92931de1eb`

## v8.6（versionCode 21）— 2026-12-26

- 改名：一键Root / 一键提权 → 「LY提权」（桌面图标、界面大标题、启动日志第一行）
- 加入 `lyj` 标记：源码注释、常量 `LYJ_MARK="lyj"`
- 加入签名校验 `lyjOfficial()`：读自己 APK 的签名证书 SHA-256，和官方值比对；不一致弹「签名校验失败：非官方改包」并退出，提权入口另有 `lyjGuard()` 兜底。重签的改包装上也跑不起来
- APK 7,164,916 B，sha256 `306b47dc2bd87dd6…`

## v8.5（versionCode 20）— 2026-12-25

- 日志目录从 Download 改到自建文件夹 `/sdcard/OneRoot/`：
  - `oneroot-<时间>-成功|失败.log`（每次提权结束自动存）
  - `diag.log`、`exp.log`
- 写入通道依次尝试：App 直写 → Shizuku shell cp → su cp → hu relay cp；全失败退回 `Android/data/com.lio.oneroot/files/logs/`
- 右上角【保存日志】手动另存（SAF）保留

## v8.4（versionCode 19）— 2026-12-25

- 新增【重启】按钮（一键重启）：
  - 通道：hu relay → Shizuku shell（`svc power reboot`）→ su → 提示手动
- 修复卡在第四步：Shizuku 输出读取加超时（`zsh()` / `zsh2t()` 带 deadline）

## v8.3（versionCode 18）— 2026-12-25

- 提权成功后自动打开 KernelSU 管理器（延迟 1.2s）
- 步骤清单每步标注默认耗时（提权 6 步 / 检测 5 步）

## v8.2（versionCode 17）— 2026-12-25

- 修实测崩溃：loader CFI 写入失败（半加载）后 App 还继续跑 `ksu_setup.sh` → 内核崩溃重启
- 监听 loader 输出里的 `cfi stage failed` / `misc_fops mismatch` / `module loaded OK`，CFI 失败直接停在第 5 步返回，不再执行后续

## v8.1（versionCode 16）— 2026-12-25

- 去掉「binder 请求失败」提示（ShizukuManagerProvider 的 SecurityException，对提权无影响）
- 「运行日志」改为「执行步骤」清单（6 步，状态：待执行 / 进行中 / 完成 / 失败 / 跳过）；详细日志默认折叠
- 顶部加「当前设备 / 系统」卡片（机型 / 系统 / Android / 内核 / 适配徽章）+ 运行时适配校验：不匹配直接拒绝执行
- 整页 ScrollView

## v8.0（versionCode 15）— 2026-12-25

- CFI 阶段失败修复：payload 的 `cve.so` 换回 repro 版（2345984B），CVE_SIZE 同步
- 加 `ulimit -n 65536` 与 `/proc/buddyinfo` 诊断输出
- 按 Miuix（HyperOS）风格重做界面（纯 View 实现）：状态卡片 + 大号百分比 + 进度条 + 一键提权 / 一键检测按钮 + 日志卡片
- 新增日志：每次提权结束自动存一份（成功/失败），右上角【保存日志】手动另存
- 换了新签名密钥（CN=oneroot）

## 更早

v5.x – v7.x：Magisk live 安装路线（`magisk-43499-device.sh`），见另一个仓库 LIO-AN00-Root。