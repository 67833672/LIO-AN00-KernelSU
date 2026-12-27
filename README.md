# LIO-AN00 KernelSU 临时提权（越狱模式）

> 华为 Mate 30 Pro 5G（LIO-AN00） · HarmonyOS 4.2.0.136 · Linux 5.10.43 · aarch64

用 CVE-2026-43499 拿内核 root，再以 LKM late-load 方式加载打过补丁的 kernelsu.ko，
KernelSU 管理器会显示「工作中 [越狱模式]」。

不用解 bootloader，不刷 boot / TWRP，不改系统分区。重启失效，再点一次就行。

酷安作者：**为什么不放假呢**

## 适配

| 项 | 值 |
| --- | --- |
| 机型 | HUAWEI Mate 30 Pro 5G（LIO-AN00） |
| 系统 | HarmonyOS 4.2.0.136（C00E136R5P4），Android 12 / API 31 |
| 内核 | Linux 5.10.43 aarch64 |
| 前提 | 已解锁屏幕；走电脑时要开 USB 调试 |

只在这一个版本上跑通。别的机型 / 系统版本内核偏移不同，不要直接套。

## 每个文件的作用

### apk/

- `LY提权-v9.19.apk` — 手机端提权 APP（包名 `com.lio.oneroot`，versionCode 46）。顶部是设备/系统卡片，【一键提权】先弹「选择提权方案」选方案一（自研 repro）/ 方案二（华子版）→ 6 步进度（每步标了默认耗时），【一键检测】查设备 / Root / 框架 / 环境；每次提权结束自动存日志到 `/sdcard/OneRoot/`，右上角可另存；内置的 payload 和本仓库 `payload/` 是同一套，不依赖电脑；签名证书 SHA-256 `0dd73c9a…`，可直接覆盖 v8.7 起的所有版本。

- `KernelSU-manager.apk` — KernelSU 管理器 v3.3.2（UAPI 7）。提权完打开它，应显示「工作中 [越狱模式]」；su 授权、模块开关也在这里。

### payload/

- `cve.so` — CVE-2026-43499 的 exploit 载荷（2345984B，repro 版）。用 `LD_PRELOAD` 加载到 `/system/bin/true` 里跑，成功后留下 hu 通道。
- `cve2.so` — 同一 exploit 的另一编译版（2427224B，华子提权同款，A/B 实测与 repro 无差别）。v9.15 起内置双方案，点【一键提权】先选方案一/方案二，分别用 cve.so / cve2.so。
- `hu` — exploit 成功后的 root 命令转发器：`hu -c '<命令>'` 以 uid=0 执行。
- `pc_exploit.sh` — 跑 exploit 的包装脚本（清 `exp.log`、设环境变量、LD_PRELOAD 调 `/system/bin/true`）。
- `pc_text.sh` — 读 `/proc/kallsyms` 里的 `_text` 地址，用来算 KASLR slide。
- `pc_muid.sh` — 读 KernelSU 管理器的 uid（加载 ko 时当 `lio_manager_uid` 传）。
- `ksu/kernelsu_tas_patched_v2.ko` — TAS 版 kernelsu.ko（v3.3.1-32680）的 LIO 偏移补丁版：task_struct 偏移统一 +64（266 处）、signal 2048→2112（2 处），共 268 处。
- `ksu/load_ko_lio_tas` — 模块加载器：回填符号地址和 slide 进 ko，再 `init_module`（late-load）。
- `ksu/pc_load.sh` — 用 `<slide> <uid>` 调 `load_ko_lio_tas` 的壳，里头是加载参数（allow_shell / lio_fake_policy / lio_manager_uid / su_path …）。
- `ksu/ksu_setup.sh` — 用户态安装：写 `/data/adb/su`（su_fdchan），铺 `/data/adb/ksu/bin/{ksud,ksud.real,su_fdchan,busybox}`，建 `/data/adb/ksud` 软链，恢复 `sig_enforce`。
- `ksu/bin/busybox` — 安装脚本用的小工具集。
- `ksu/bin/ksud` — ksud 入口壳，`su` 等命令走它。
- `ksu/bin/ksud.real` — ksud 本体（5.4MB）。
- `ksu/bin/su_fdchan` — su 本体（fd 通道版）。

### src/app/

- `MainActivity.java` — LY提权 v9.19 的全部源码（单 Activity；除 Shizuku 接口外只用 Android 自带 API）。
- `AndroidManifest.xml` — 清单。
- `build.sh` — 原云主机用的构建脚本（aapt2 → javac → d8 → zipalign → apksigner），里面的 ROOT/SDK 路径是写死的，换机器要自己改；仓库不包含签名密钥和 Shizuku 依赖 jar。

### docs/

- `使用说明.txt` — 文本版使用说明。
- `更新日志-v9.8.txt` ~ `更新日志-v9.19.txt` — v9.8 到 v9.19 各版改动记录（最新 v9.19：方案弹框去掉说明文字，只留 方案一 / 方案二 / 取消；v9.18：删掉测试用统计；v9.17：getFilesDir 锁死修复；v9.16：方案按钮去后缀；v9.15：双方案选择；v9.12：失败后改弹确认框）。
- `更新日志-v9.7.txt` — v9.7 的改动记录（CFI 误判修复：只看最后一次 CFI 事件）
- `更新日志-v9.6.txt` — v9.6 的改动记录（冷却 40s / 重启弹窗 10s / hu relay 轮询等待）
- `更新日志-v9.5.txt` — v9.5 的改动记录（清两处小残留 + 冲突检查）
- `更新日志-v9.4.txt` — v9.4 的改动记录（深度审查修复：attempt 标记位置 / UI 日志上限 / 过时文案）
- `更新日志-v9.3.txt` — v9.3 的改动记录（sh2 / runPb 超时兜底 + 日志防膨胀）
- `更新日志-v9.2.txt` — v9.2 的改动记录（自动重启前先弹窗提示，5 秒倒计时）
- `更新日志-v9.1.txt` — v9.1 的改动记录（病态式日志：命令进出 / [step] / [env] 快照）
- `更新日志-v9.0.txt` — v9.0 的改动记录（单通道 + 状态快照门禁 + 统一失败出口）
- `更新日志-v8.11.txt` — v8.11 的改动记录（残留排查 + 清理 cve-exp64 临时文件）
- `更新日志-v8.10.txt` — v8.10（含 v8.9）的改动记录（68% 干等、init_module 卡死、失败自动重启）。
- `更新日志-v8.8.txt` — v8.8 的改动记录（exp.log 路径、部署 / 安装校验、重启通道）。
- `更新日志-v8.7.txt` — v8.7 的改动记录（修了日志里暴露的几个卡点）。
- `更新日志-v8.6.txt` — v8.6 的改动记录。

`CHANGELOG.md` 是 v8.0–v9.0 的改动汇总；`LICENSE` 是 GPL-3.0。

## 使用方法（手机端）

1. 装 `apk/LY提权-v9.19.apk`。华为提示未备案 / 风险时：继续安装 → 输华为帐号密码。
2. 打开「LY提权」，点【一键提权】→ 先弹「选择提权方案」选方案一（自研 repro）/ 方案二（华子 cve.so）→ 等 6 步跑完：环境校验 → 准备 payload → 部署到 shell 域 → exploit 提权 → 加载 kernelsu.ko → 安装 su / ksud 并验证。exploit 这一般要 20–70 秒。**v9.0 起只走 Shizuku 一条通道**（同 adb shell 的 shell 域），Shizuku 要先激活。提权过程中保持 APP 在前台；**同一次开机只允许跑一发**——试过/失败后再点会报 `E-NOT-CLEAN` 自动重启换开机，开机后重新激活 Shizuku 再点。
3. 装 `apk/KernelSU-manager.apk`，打开后应显示「工作中 [越狱模式]」。
4. 手机重启后 root 会掉，再点一次【一键提权】。

## 手动流程（adb / shell，脚本失败时照着来）

```
adb push payload /data/local/tmp/ksu_pkg
adb shell
cd /data/local/tmp/ksu_pkg
chmod 755 hu cve.so pc_exploit.sh pc_text.sh pc_muid.sh ksu/load_ko_lio_tas ksu/pc_load.sh ksu/ksu_setup.sh ksu/bin/*

sh pc_exploit.sh              # 1) 跑 exploit
./hu -c id                    #    应为 uid=0(root)

./hu -c "sh pc_text.sh"       # 2) 取 _text 地址，slide = _text - 内核链接基址
./hu -c "sh pc_muid.sh"       # 3) 取 KernelSU 管理器 uid

./hu -c "sh ksu/pc_load.sh <slide> <uid>"                    # 4) 加载 kernelsu.ko
./hu -c "sh ksu/ksu_setup.sh /data/local/tmp/ksu_pkg/ksu"    # 5) 装 su / ksud

/data/adb/su -c id            # 6) 验证
/data/adb/su -c "/data/adb/ksu/bin/ksud --self-check"
```

## 原理（简）

1. `LD_PRELOAD=cve.so /system/bin/true` 跑 CVE-2026-43499，拿到 uid=0，留下 `hu` 转发通道。
2. 从 kallsyms 读 `_text` 算 KASLR slide（每次开机都会变）。
3. `load_ko_lio_tas` 回填符号地址和 slide，late-load 加载打过 LIO 偏移补丁的 `kernelsu.ko`。
4. `ksu_setup.sh` 把 su / ksud 装到 `/data/adb`，KernelSU 管理器就显示「工作中 [越狱模式]」。

## 注意 / 已知问题

- 只验证过 LIO-AN00 + 4.2.0.136 + 内核 5.10.43。
- exploit 有失败概率（CFI failed 等）：重启手机，开机等 40 秒以上再试；同一次开机不要连续重试。
- **加载 ko 卡住 / 超时**：第 5 步超过 60 秒没反应，日志出现 `E-KSU-TIMEOUT`；同一次开机再点也会先被 `E-NOT-CLEAN` 门禁拦住。
- **exploit 失败后不再硬撑**：超时（`E-S2-TIMEOUT`）或 CFI 阶段失败（`E-S2-CFI`）直接判失败并停住，不再继续「KSU 激活」。（v8.7 的 `E-HU-DEPLOY` 是误判——`hu deploy ok=0` 其实是成功，已删。）
- **v9.0 起：统一失败出口** `fail(code)`：随机类（`E-S2-CFI` / `E-S2-TIMEOUT` / `E-S2-PANIC` / `E-S2-STUCK` / `E-S2-EX` / `E-ROOT-VERIFY` / `E-KSU-SLIDE` / `E-KSU-CFI` / `E-KSU-TIMEOUT` / `E-KSU-LOAD` / `E-NOT-CLEAN`）自动重启；代码/前置类（`E-DEVICE` / `E-SHIZUKU` / `E-S1-DEPLOY` / `E-S1-PERM` / `E-KSU-INSTALL` / `E-KSU-VERIFY`）停住报码。失败表见 `docs/更新日志-v9.0.txt`。v9.12 起失败后不自动重启：随机类失败弹确认框（取消 / 重启 → 确认重启 → 5 秒倒计时后重启手机）；代码/前置类停住只报码。
- **v9.0 起只走 Shizuku shell 单通道**（同 adb shell 的 shell 域）；app 域 exploit 兜底 / app 域 hu 通道已删。Shizuku 不在/未授权 → `E-SHIZUKU` 提示去激活。
- **状态快照门禁**：每次点【一键提权】先打 `[snap] boot=… 开机=…s Shizuku=… ksu=… hu=… su=… 本次开机已试过=… /dev/ashmem 节点=…`；本次开机试过 / hu 残留 / ksu 半截 → `E-NOT-CLEAN` 自动重启；已在线（ksu+su uid=0）→ 只做状态确认；开机 < 40s 先冷却。
- **CFI 失败不会崩内核**：失败日志里 `errno=25 / write_ret=-1 / dirty=0` —— 写原语没生效，misc_fops 没被改，内核原样，所以能照常回桌面；真正危险的是写进去了没还原（`dirty=1`）的半脏状态。
- **部署校验**：部署到 shell 域后逐个校验文件存在 / 大小（`E-S1-DEPLOY`）与可执行权限（`E-S1-PERM`）；内部 / 外部 payload 也校验（缺文件或大小不对自动重解压；`PAYLOAD_VER` 8.9 升级首跑清掉旧版残留）。
- **KSU 安装校验**：`ksu_setup.sh` 后校验 `/data/adb/su`、`/data/adb/ksu/bin/ksud` 可执行且 `ksud --self-check` 有 `version=`，不过报 `E-KSU-INSTALL`。
- **【重启】按钮**：走 Shizuku shell（同 adb shell 的 `reboot`），不再走 hu relay（`hu -c reboot` 会把系统冻住）；没有 Shizuku 再试 su。
- **提权中途划掉后台**：前台日志会断在最后一行；v9.0 起同一次开机已开打（`.attempt_boot_id`）→ 再点会报 `E-NOT-CLEAN` 自动重启换干净开机（不再走「hu 存活就接着激活」的捷径）。
- 加载 ko 报 `errno=129`（Key was rejected）：模块签名开关 `sig_enforce` 没清掉，重启重来。
- loader 输出里的 `sig_enforce now=N` 后面跟一句 `[!] sig_enforce 未清 0` 是旧提示误报；以 `[+] module loaded OK` / `/proc/modules` 里出现 `kernelsu` 为准。
- v8.7 起激活成功后会尝试把 SELinux 从 permissive 恢复 Enforcing（`echo 1 > /sys/fs/selinux/enforce`），并再验一次 `su -c id`；失败会自动退回 permissive，不影响本次 root。
- 重启后 root 通道断掉是正常的，重新点【一键提权】。
- **签名变更**：v8.7 换了密钥重签（证书 SHA-256 `0dd73c9a16028bf62b29e6592f56fda2fe534ccecc08792632eb986525429d7f`，CN=oneroot）。装有 v8.6 及以前版本的先卸载旧版；APP 内 `LYJ_SIG_SHA256` 已同步，非本签名改包会被拒绝运行。
- 越狱模式会在 `/proc/modules` 留 `kernelsu` 行、`/system/bin/su` 等痕迹；隐藏 / 过检测不在这个仓库范围内。
- TEE / KeyAttestation 这类检测项是越狱模式固有的，本地压不掉。

## 开源与二创

- 本仓库按 GPL-3.0 开源：可以看、可以改、可以再发。
- 二创（移植、改界面、修 bug、打包）欢迎，二创后声明是二创、带上本仓库署名和链接就行，见 [二创说明.md](二创说明.md)。
- 这个仓库本身也是二创，不是从零写的：
  - 漏洞分析与 exploit 底子：Linuxoid-cn/CVE-2026-43499-Poc-Analysis、x-spy/CVE-2026-43499-popsicle、Colorful-glassblock/duchamp-root；
  - 越狱模式的内核模块：TAS 版 kernelsu.ko 及 LIO 偏移补丁；
  - KernelSU 管理器、ksud、ksud.real：来自 KernelSU 项目；
  - Kirin 990 / 5.10.43 的越狱思路：IonStack-HW、Hagisk、oxf-an10-port 等项目。

## 致谢

- Linuxoid-cn（CVE-2026-43499 公开分析）
- x-spy、Colorful-glassblock（同漏洞的其他适配）
- TAS（kernelsu.ko 越狱模式版）
- KernelSU（weishu / tiann）
- IonStack-HW、Hagisk、oxf-an10-port（Kirin 990 的 5.10.43 适配）
- Android NDK / LLVM clang、vmlinux-to-elf

## 免责声明

> 本项目只用于安全研究、漏洞分析和自有设备的学习测试。
> 未经授权对他人设备提权、入侵或破坏可能违反法律法规，后果自负。
> 作者不对任何滥用或由此产生的损失负责。使用前请确认你有这台设备的合法处置权。

## License

GPL-3.0，见 [LICENSE](LICENSE)。分发的 KernelSU 组件遵循其上游 GPL-2.0。
