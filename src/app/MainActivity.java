package com.lio.oneroot;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.text.method.ScrollingMovementMethod;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;

/* ==============================================================
 *  LY提权 —— lyj
 *  作者标记 lyj：本注释 + 常量 LYJ_MARK + 签名校验 lyjOfficial()
 *  v8.7 官方签名证书 SHA-256：0dd73c9a16028bf62b29e6592f56fda2fe534ccecc08792632eb986525429d7f
 *  （v8.6 及以前为 9b20afed…，v8.7 起更换签名，旧版需先卸载）
 *  改包 / 重签 / 改名 → 签名校验失败 → 直接拒绝运行
 * ============================================================== */
// lyj
public class MainActivity extends Activity {
    /* exploit 环境串（与电脑侧一键root.bat 第 15 行一致） */
    static final String TAG_ENV =
        "ROOTSVC=1 SVC_SID=73 SVC_FINAL_INIT=1 SVC_CTX_NAME=off EXPLOIT_ATTEMPTS=8 SVC_PERM=1 SKIP_CGROUP=1 SKIP_HU=1 NO_KEEPER=1";

    /* Shizuku 通道的部署根目录（shell_data_file，shell 域可写可执行） */
    static final String WD = "/data/local/tmp/oneroot";
    /* v8.8: exploit 的 exp.log 实际写在 TMPDIR=/data/local/tmp 下，不是 WD —— 之前读 WD/exp.log 一直读不到 */
    static final String EXP_LOG = "/data/local/tmp/exp.log";

    /* v7.0: payload 清单（assets → filesDir → Shizuku 部署共用）—— 只保留 KSU 所需 */
    static final String[] PAYLOAD_FILES = {
        "cve.so", "cve2.so", "hu",
        /* KernelSU 激活包（TAS kernelsu.ko 修正版 + loader + 用户态） */
        "ksu/kernelsu_tas_patched_v2.ko", "ksu/load_ko_lio_tas", "ksu/ksu_setup.sh",
        "ksu/bin/su_fdchan", "ksu/bin/ksud", "ksu/bin/ksud.real", "ksu/bin/busybox"
    };
    /* v8.8: 每个 payload 文件的期望字节数（与 PAYLOAD_FILES 一一对应）—— 部署后校验用 */
    static final long[] PAYLOAD_SIZES = {
        2345984L, 2427224L, 16000L,
        250912L, 1553880L, 1739L,
        706440L, 635600L, 5427408L, 1710600L
    };
    /* v6.0: 管理器的包名（lio_manager_uid 用） */
    static final String KSU_MGR_PKG = "me.weishu.kernelsu";
    /* v8.1: 设备/系统适配白名单 —— 只允许 华为 Mate 30 Pro 5G（LIO-AN00）+ HarmonyOS 4.2.0.136 */
    static final String EXPECT_MODEL = "LIO-AN00";
    static final String EXPECT_DISPLAY_PREFIX = "LIO-AN00 4.2.0.136";
    static final int EXPECT_SDK = 31;
    static final String EXPECT_KERNEL_PREFIX = "5.10.43";

    TextView log;
    TextView tvPct;      /* v8.0: 大号百分比 */
    TextView tvStage;    /* v8.0: 阶段文字 */
    TextView tvStat;     /* v8.0: Shizuku / KernelSU 状态行 */
    ProgressBar pb;
    /* v8.1: 设备卡片 / 步骤清单 / 折叠日志 */
    TextView tvDevBadge, tvDevLine1, tvDevLine2, tvDevLine3;
    boolean devOk = false;
    String devModel = "", devDisplay = "", devRelease = "", devKernel = "", devWhy = "";
    int devSdk = 0;
    LinearLayout stepsBox;
    TextView tvLogToggle;
    ScrollView logScroll;
    String[] stepTitles;
    int[] stepState;
    String[] stepDetail;
    TextView[] stepBadge, stepLabel, stepStatus, stepDetailTv, stepTime;
    int stepCur = -1;
    static final int ST_PENDING = 0, ST_RUNNING = 1, ST_DONE = 2, ST_FAIL = 3, ST_SKIP = 4;
    static final String[] ROOT_STEPS = {
        "环境校验（机型 / 系统）",
        "准备 payload 文件",
        "部署到 shell 域",
        "exploit 提权（CVE-2026-43499）",
        "加载 kernelsu.ko（越狱模式）",
        "安装 su / ksud 并验证"
    };
    static final String[] CHECK_STEPS = {
        "设备信息", "Root 权限", "框架 / 模块", "环境", "汇总"
    };
    /* v8.3: 每步「不出问题的默认耗时」标注（取自 12-19/12-29 成功日志实测中位）
       ① 环境校验 <1s ② payload 就绪 <1s~3s ③ 部署 0.5~2s ④ exploit 18~68s ⑤ loader 0.4~1.5s ⑥ setup 1.3s */
    static final String[] ROOT_STEP_TIME = {"≈1s", "≈3s", "≈2s", "≈45s", "≈2s", "≈2s"};
    static final String[] CHECK_STEP_TIME = {"≈1s", "≈3s", "≈1s", "≈2s", "≈1s"};
    /* v8.0: 本次一键提权结果标记 0=未出结果 1=成功 2=失败（setProg 自动置位） */
    volatile int runResult = 0;
    /* v8.2: loader 输出监视 —— TAS kernelsu.ko 内嵌 exp64 在 CFI 阶段失败会打印 "cfi stage failed"；
       此时 init_module 仍可能返回 0（"module loaded OK" = 半加载）→ 必须中止后续 ksu_setup，避免在坏状态上继续 */
    volatile boolean cfiStageFailed = false;
    volatile boolean loaderModuleLoaded = false;
    /* v8.7: 同一次开机内 loader 超时卡死标记（按 boot_id 判断，避免同一次开机反复 init_module 卡死） */
    static final String HANG_MARK = ".load_hang_boot";
    static final int REQ_SAVE_LOG = 20031;
    /* v8.0: 换回 repro 版 cve.so（2345984B，内嵌 exp64=2157200 —— 之前成功的那个；
       lion-port/build 的 2427224B 构建在 CFI 阶段必挂 probe ENOTTY） */
    static final long CVE_SIZE = 2345984L;
    /* v9.15: 方案二 cve.so（华子提权同款，2427224B）*/
    static final long CVE2_SIZE = 2427224L;
    /* v8.0: payload 版本号 —— APK 升级后强制重解压（payload 只含 KSU 所需：cve.so/hu/ksu/*）
       v8.8: 8.0 → 8.8 —— 升级后首跑自动 delTree 重解压，把旧版内部弹药/残留文件清干净 */
    static final String PAYLOAD_VER = "8.9";
    /* 外部 payload 路径（shell 域可读；getExternalFilesDir 的物理路径） */
    static final String PLEX = "/storage/emulated/0/Android/data/com.lio.oneroot/files/payload";
    Handler h = new Handler(Looper.getMainLooper());
    File pl, cache;
    String uid;
    AtomicBoolean busy = new AtomicBoolean(false);
    volatile boolean rebootPromptOn = false;   /* v9.2: 重启弹窗正在倒计时（防重复弹窗/重复重启） */
    final StringBuilder diagAll = new StringBuilder();
    /* v8.5: 日志自建目录（用户目录 /sdcard/OneRoot/，不再写 Download） */
    static final String LOG_DIR = "/sdcard/OneRoot";
    /* v9.3: 病态日志防膨胀 —— 内存 diagAll 最多留 ~2M 字符；diag.log 文件过 8MB 轮转成 diag.log.old */
    static final int DIAG_MAX_CHARS = 2000000;
    static final long DIAG_FILE_MAX = 8L * 1024 * 1024;
    static final java.text.SimpleDateFormat TS_FMT =
        new java.text.SimpleDateFormat("MM-dd HH:mm:ss.SSS", java.util.Locale.US);
    static final java.text.SimpleDateFormat FULL_FMT =
        new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US);
    static String tsNow() { return TS_FMT.format(new java.util.Date()); }
    static long uptimeSec() { return android.os.SystemClock.elapsedRealtime() / 1000; }

    /* v8.7: boot_id 标记 —— loader 超时一次后，同一次开机内不再重复加载 kernelsu.ko */
    String bootId() {
        try {
            FileInputStream in = new FileInputStream("/proc/sys/kernel/random/boot_id");
            byte[] b = new byte[64];
            int n = in.read(b);
            in.close();
            if (n > 0) return new String(b, 0, n, "UTF-8").trim();
        } catch (Throwable ignored) {}
        return tidy(sh2(3000, "cat", "/proc/sys/kernel/random/boot_id"));
    }
    /* v9.10: “本次开机”标识 —— 不能再用 boot_id：exploit 的 slide boot_id 补丁会把内核 boot_id 写成指针形状
       （2fbeb882-944f-44eb-… → b8be94aa-e9ff-ffff-…），同一次开机里 boot_id 就变了 → triedThisBoot()/loadHungThisBoot()
       的标记全部失效。09:47 那发就是：09:28 打过（标记 = 改之前的 boot_id）→ exploit 改了 boot_id →
       09:47 triedThisBoot()=false → E-NOT-CLEAN 没拦住 → 在 init_module 刚自旋过的脏开机里又跑了一遍 exploit
       → rootsvc 阶段黑屏重启。
       改用「墙钟 - elapsedRealtime = 开机时刻（epoch 秒）/ 10」：同一次开机恒定，重启即变，exploit 不碰它。 */
    String bootKey() {
        long t = System.currentTimeMillis() / 1000 - uptimeSec();
        return "bt" + (t / 10);
    }

    boolean loadHungThisBoot() {
        String cur = bootKey();
        return cur.equals(readTxt(new File(pl, HANG_MARK)));
    }
    void markLoadHung() {
        writeTxt(new File(pl, HANG_MARK), bootKey());
    }
    void clearLoadHung() { new File(pl, HANG_MARK).delete(); }

    /* v9.0: 本次开机是否已经开打过（记 boot_id）—— 同一次开机只允许跑一发，脏了自动重启换开机
       v9.4: 标记放 getFilesDir() 根目录（不放 payload/ 里 —— ensurePayload 的 delTree(pl) 会把标记连锅端） */
    static final String ATTEMPT_MARK = ".attempt_boot_id";
    File attemptMarkFile() { return new File(filesDirPath(), ATTEMPT_MARK); }
    boolean triedThisBoot() {
        return bootKey().equals(readTxt(attemptMarkFile()));
    }
    void markTriedThisBoot() {
        writeTxt(attemptMarkFile(), bootKey());
    }

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        filesDirCache = getFilesDir().getAbsolutePath(); /* v9.17: 启动即缓存（此时无并发、锁正常） */
        pl = new File(filesDirPath(), "payload");
        cache = getCacheDir();
        uid = String.valueOf(getApplicationInfo().uid);
        extFilesPath(); /* v9.11: 启动即缓存外部目录路径（此时 FUSE 正常；exploit 后不再调 getExternalFilesDir） */
        startWatchdog(); /* v9.11: 流程心跳看门狗 */

        /* v8.1 UI：Miuix（HyperOS）风格 —— #F7F7F7 底 + 白色 16dp 圆角卡片 + #3482FF 主色
           版式（自上而下）：标题 +【保存日志】→ 当前设备/系统卡片（适配校验）
                            → 进度卡片 → 执行步骤卡片 → 一键提权 / 一键检测 → 详细日志（默认折叠） */
        ScrollView page = new ScrollView(this);
        page.setBackgroundColor(0xFFF7F7F7);
        page.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFFF7F7F7);
        root.setPadding(dp(18), dp(20), dp(18), dp(14));

        /* ---- 顶部：大标题 + 右侧【保存日志】文字按钮 ---- */
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView tvTitle = new TextView(this);
        tvTitle.setText("LY提权");
        tvTitle.setTextSize(26f);
        tvTitle.setTextColor(0xFF000000);
        tvTitle.setTypeface(Typeface.DEFAULT_BOLD);
        head.addView(tvTitle, new LinearLayout.LayoutParams(0, -2, 1f));
        TextView btnSave = mkTextBtn("保存日志", 0xFF3482FF);
        btnSave.setOnClickListener(v -> manualSaveLog());
        head.addView(btnSave, new LinearLayout.LayoutParams(-2, -2));
        root.addView(head);

        TextView tvSub = new TextView(this);
        tvSub.setText("KernelSU 越狱模式 · 仅适配 LIO-AN00 / HarmonyOS 4.2.0.136");
        tvSub.setTextSize(13f);
        tvSub.setTextColor(0xFF8C93B0);
        tvSub.setPadding(dp(2), dp(3), 0, dp(10));
        root.addView(tvSub);

        /* ---- v8.1 设备卡片：当前手机 / 当前系统 + 适配徽章 ---- */
        LinearLayout devCard = new LinearLayout(this);
        devCard.setOrientation(LinearLayout.VERTICAL);
        devCard.setBackground(roundRect(0xFFFFFFFF, 16f));
        devCard.setPadding(dp(16), dp(12), dp(16), dp(12));
        devCard.setElevation(dp(1));

        LinearLayout devHead = new LinearLayout(this);
        devHead.setOrientation(LinearLayout.HORIZONTAL);
        devHead.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView tvDevLbl = new TextView(this);
        tvDevLbl.setText("当前设备 / 系统");
        tvDevLbl.setTextSize(13f);
        tvDevLbl.setTextColor(0xFF8C93B0);
        devHead.addView(tvDevLbl, new LinearLayout.LayoutParams(0, -2, 1f));
        tvDevBadge = new TextView(this);
        tvDevBadge.setTextSize(12f);
        tvDevBadge.setTypeface(Typeface.DEFAULT_BOLD);
        tvDevBadge.setPadding(dp(8), dp(2), dp(8), dp(2));
        tvDevBadge.setText("检测中…");
        tvDevBadge.setTextColor(0xFF8C93B0);
        tvDevBadge.setBackground(roundRect(0xFFF0F0F0, 10f));
        devHead.addView(tvDevBadge, new LinearLayout.LayoutParams(-2, -2));
        devCard.addView(devHead);

        tvDevLine1 = new TextView(this);
        tvDevLine1.setTextSize(16f);
        tvDevLine1.setTextColor(0xFF000000);
        tvDevLine1.setTypeface(Typeface.DEFAULT_BOLD);
        tvDevLine1.setPadding(0, dp(6), 0, dp(2));
        tvDevLine1.setText("正在读取机型 …");
        devCard.addView(tvDevLine1);

        tvDevLine2 = new TextView(this);
        tvDevLine2.setTextSize(13f);
        tvDevLine2.setTextColor(0xCC000000);
        tvDevLine2.setText("正在读取系统 …");
        devCard.addView(tvDevLine2);

        tvDevLine3 = new TextView(this);
        tvDevLine3.setTextSize(11f);
        tvDevLine3.setTextColor(0xFF8C93B0);
        tvDevLine3.setPadding(0, dp(3), 0, 0);
        tvDevLine3.setText(" ");
        devCard.addView(tvDevLine3);

        LinearLayout.LayoutParams devLp = new LinearLayout.LayoutParams(-1, -2);
        devLp.setMargins(0, 0, 0, dp(12));
        root.addView(devCard, devLp);

        /* ---- 状态卡片：进度 / 阶段 / 进度条 / 一行环境状态 ---- */
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(0xFFFFFFFF, 16f));
        card.setPadding(dp(16), dp(14), dp(16), dp(12));
        card.setElevation(dp(1));

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView tvLbl = new TextView(this);
        tvLbl.setText("当前进度");
        tvLbl.setTextSize(13f);
        tvLbl.setTextColor(0x99000000);
        row1.addView(tvLbl, new LinearLayout.LayoutParams(0, -2, 1f));
        tvPct = new TextView(this);
        tvPct.setText("0%");
        tvPct.setTextSize(24f);
        tvPct.setTextColor(0xFF3482FF);
        tvPct.setTypeface(Typeface.DEFAULT_BOLD);
        row1.addView(tvPct, new LinearLayout.LayoutParams(-2, -2));
        card.addView(row1);

        tvStage = new TextView(this);
        tvStage.setText("待机");
        tvStage.setTextSize(15f);
        tvStage.setTextColor(0xCC000000);
        tvStage.setPadding(0, dp(2), 0, dp(10));
        card.addView(tvStage);

        pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        pb.setMax(100);
        pb.setProgressTintList(android.content.res.ColorStateList.valueOf(0xFF3482FF));
        pb.setProgressBackgroundTintList(android.content.res.ColorStateList.valueOf(0xFFE8E8E8));
        card.addView(pb, new LinearLayout.LayoutParams(-1, dp(6)));

        tvStat = new TextView(this);
        tvStat.setText("Shizuku: --   |   KernelSU: --");
        tvStat.setTextSize(12f);
        tvStat.setTextColor(0xFF959595);
        tvStat.setPadding(0, dp(10), 0, 0);
        card.addView(tvStat);

        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(-1, -2);
        cardLp.setMargins(0, 0, 0, dp(12));
        root.addView(card, cardLp);

        /* ---- v8.1 执行步骤卡片（替代原来的运行日志） ---- */
        LinearLayout stepsCard = new LinearLayout(this);
        stepsCard.setOrientation(LinearLayout.VERTICAL);
        stepsCard.setBackground(roundRect(0xFFFFFFFF, 16f));
        stepsCard.setPadding(dp(14), dp(10), dp(14), dp(6));
        stepsCard.setElevation(dp(1));
        TextView tvStepsTitle = new TextView(this);
        tvStepsTitle.setText("执行步骤");
        tvStepsTitle.setTextSize(15f);
        tvStepsTitle.setTypeface(Typeface.DEFAULT_BOLD);
        tvStepsTitle.setTextColor(0xFF000000);
        stepsCard.addView(tvStepsTitle);
        stepsBox = new LinearLayout(this);
        stepsBox.setOrientation(LinearLayout.VERTICAL);
        stepsBox.setPadding(0, dp(6), 0, 0);
        stepsCard.addView(stepsBox);
        LinearLayout.LayoutParams stepsLp = new LinearLayout.LayoutParams(-1, -2);
        stepsLp.setMargins(0, 0, 0, dp(12));
        root.addView(stepsCard, stepsLp);

        /* ---- 主按钮【一键提权】（#3482FF 圆角 16dp） ---- */
        TextView b1 = mkBtn2("一 键 提 权", 0xFF3482FF, 0xFFFFFFFF);
        b1.setOnClickListener(v -> askPlan()); /* v9.15: 先弹方案选择（方案一 repro / 方案二 华子） */
        LinearLayout.LayoutParams b1lp = new LinearLayout.LayoutParams(-1, dp(52));
        b1lp.setMargins(0, 0, 0, dp(10));
        root.addView(b1, b1lp);

        /* ---- v8.4 次按钮行：【一键检测】 + 【重启】（等宽并排，48dp 高） ---- */
        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);

        TextView b4 = mkBtn2("一 键 检 测", 0xFFEAF2FF, 0xFF3482FF);
        b4.setTextSize(16f);
        b4.setOnClickListener(v -> runBg(this::doCheck));
        LinearLayout.LayoutParams b4lp = new LinearLayout.LayoutParams(0, dp(48), 1f);
        b4lp.setMargins(0, 0, dp(5), 0);
        row2.addView(b4, b4lp);

        TextView b5 = mkBtn2("重 启", 0xFFFDE7E5, 0xFFE94634);
        b5.setTextSize(16f);
        b5.setOnClickListener(v -> confirmReboot());
        LinearLayout.LayoutParams b5lp = new LinearLayout.LayoutParams(0, dp(48), 1f);
        b5lp.setMargins(dp(5), 0, 0, 0);
        row2.addView(b5, b5lp);

        LinearLayout.LayoutParams row2lp = new LinearLayout.LayoutParams(-1, -2);
        row2lp.setMargins(0, 0, 0, dp(12));
        root.addView(row2, row2lp);

        /* v9.16: 方案战绩（方案一 / 方案二 各自 成功-失败 次数） */
        tvStats = new TextView(this);
        tvStats.setTextSize(13f);
        tvStats.setTextColor(0xFF8A8A8E);
        tvStats.setPadding(dp(6), 0, dp(6), dp(10));
        root.addView(tvStats);
        loadPlanStats();
        refreshPlanStatsUi();

        /* ---- v8.1 详细日志卡片：默认折叠；展开后固定 180dp（半格） ---- */
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(roundRect(0xFFFFFFFF, 16f));
        logCard.setPadding(dp(14), dp(8), dp(14), dp(8));
        logCard.setElevation(dp(1));

        LinearLayout logHead = new LinearLayout(this);
        logHead.setOrientation(LinearLayout.HORIZONTAL);
        logHead.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView tvLogTitle = new TextView(this);
        tvLogTitle.setText("详细日志");
        tvLogTitle.setTextSize(15f);
        tvLogTitle.setTypeface(Typeface.DEFAULT_BOLD);
        tvLogTitle.setTextColor(0xFF000000);
        logHead.addView(tvLogTitle, new LinearLayout.LayoutParams(0, -2, 1f));
        tvLogToggle = mkTextBtn("展开 ▾", 0xFF3482FF);
        tvLogToggle.setOnClickListener(v -> toggleLog());
        logHead.addView(tvLogToggle, new LinearLayout.LayoutParams(-2, -2));
        logCard.addView(logHead);

        TextView tvLogTip = new TextView(this);
        tvLogTip.setText("每次提权自动存 /sdcard/OneRoot/ · 右上角【保存日志】可另存");
        tvLogTip.setTextSize(11f);
        tvLogTip.setTextColor(0xFF959595);
        tvLogTip.setPadding(0, 0, 0, dp(2));
        logCard.addView(tvLogTip);

        log = new TextView(this);
        log.setTextColor(0xFF303030);
        log.setTextSize(10f);
        log.setTypeface(Typeface.MONOSPACE);
        log.setMovementMethod(new ScrollingMovementMethod());
        logScroll = new ScrollView(this);
        logScroll.addView(log);
        logScroll.setPadding(0, dp(4), 0, 0);
        logScroll.setVisibility(View.GONE);
        logCard.addView(logScroll, new LinearLayout.LayoutParams(-1, dp(180)));
        root.addView(logCard, new LinearLayout.LayoutParams(-1, -2));

        page.addView(root, new ScrollView.LayoutParams(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(page);

        /* lyj: 官方签名校验 —— 改包/重签直接拒绝运行（见 lyjOfficial） */
        if (!lyjOfficial()) {
            new android.app.AlertDialog.Builder(this)
                .setTitle("LY提权")
                .setMessage("签名校验失败：非官方改包（lyj 签名不匹配）。\n请使用官方原版。")
                .setCancelable(false)
                .setPositiveButton("退出", (dd, ww) -> finish())
                .show();
            return;
        }

        /* 设备卡片 + 默认步骤清单（待机） */
        detectDevice();
        renderDevice();
        setSteps(ROOT_STEPS, ROOT_STEP_TIME);

        /* Shizuku binder 到达监听（sticky：server 已在则立即回调） */
        Shizuku.addBinderReceivedListenerSticky(() -> {
            say("[i] Shizuku server 在线 —— 提权将走 shell 域通道");
            refreshStat();
        });
        /* 授权结果监听：允许后自动续跑提权（v6.1: 带忙等重试，避免撞 busy 被吞） */
        Shizuku.addRequestPermissionResultListener((rc, gr) -> {
            if (gr == 0) {
                say("[OK] Shizuku 授权成功，自动继续提权 ...");
                h.postDelayed(() -> runBgWhenIdle(this::doRoot, 0), 300);
            } else {
                say("[!] Shizuku 授权被拒");
                if (stepState != null && stepCur == 2 && stepState.length == ROOT_STEPS.length
                    && stepState[2] == ST_RUNNING) step(2, ST_FAIL, "Shizuku 授权被拒");
            }
            refreshStat();
        });

        say("[i] LY提权 · lyj · payload=" + pl.getPath());
        say("[i] 通道: 唯一通道 = Shizuku shell 域（需 Shizuku 在线 + 已授权）");
        say("[i] 用法: 先启动 Shizuku server（电脑 adb / 甲壳虫 / 无线调试）并授权，再点【一键提权】");
        say("[i] 若弹 Shizuku 授权窗，点【允许】即可自动继续");
        say("[i] 每次提权的成败日志自动存 /sdcard/OneRoot/，右上角【保存日志】可另存");

        /* v8.1: 主动向 manager 请求 binder 的兜底 —— Shizuku 的 ContentProvider 只对自家管理器开放，
           app 调会抛 SecurityException，属正常（sticky listener 已覆盖，对提权无影响）→ 静默，不再显示「binder 请求失败」 */
        new Thread(() -> {
            try {
                Thread.sleep(1500);
                Bundle reply = getContentResolver().call(
                    android.net.Uri.parse("content://moe.shizuku.privileged.api.shizuku"),
                    "getBinder", null, new Bundle());
                if (reply == null) return;
                reply.setClassLoader(moe.shizuku.api.BinderContainer.class.getClassLoader());
                android.os.Parcelable p = reply.getParcelable(
                    "moe.shizuku.privileged.api.intent.extra.BINDER");
                if (p instanceof moe.shizuku.api.BinderContainer
                    && ((moe.shizuku.api.BinderContainer) p).binder != null) {
                    Shizuku.onBinderReceived(((moe.shizuku.api.BinderContainer) p).binder, getPackageName());
                }
            } catch (Throwable ignored) { /* 静默：失败属正常，不影响提权 */ }
        }, "shizuku-fetch").start();
    }

    /* ======================= lyj 标记 / 防改校验 ======================= */
    /* lyj */
    static final String LYJ_MARK = "lyj";
    /* 官方签名证书 SHA-256（ks.ks / CN=oneroot）—— lyj */
    static final String LYJ_SIG_SHA256 =
        "0dd73c9a16028bf62b29e6592f56fda2fe534ccecc08792632eb986525429d7f";

    /* lyj: 官方签名校验 —— 只认 lyj 的 ks.ks 签出来的包；
       改包 / 重签（AOSP 测试证书、别人同 CN 的证书都不行）→ false */
    boolean lyjOfficial() {
        try {
            android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(
                getPackageName(), android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
            android.content.pm.SigningInfo si = pi.signingInfo;
            android.content.pm.Signature[] sigs =
                (si != null) ? si.getApkContentsSigners() : pi.signatures;
            if (sigs == null || sigs.length == 0) return false;
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            for (android.content.pm.Signature sg : sigs) {
                byte[] d = md.digest(sg.toByteArray());
                StringBuilder sb = new StringBuilder();
                for (byte x : d) sb.append(String.format("%02x", x));
                if (sb.toString().equals(LYJ_SIG_SHA256)) return true;
            }
            return false;
        } catch (Throwable t) { return false; }
    }

    /* lyj: 执行任何提权动作前的兜底 */
    boolean lyjGuard() {
        if (lyjOfficial()) return true;
        say("[E-SIGN] 签名校验失败：非官方改包（lyj 签名不匹配），已拒绝执行");
        return false;
    }

    /* ===== v8.0 UI 小工具（Miuix 风格：dp 圆角 / 水波纹 / 文字按钮 / 大按钮） ===== */
    int dp(float v) { return (int) (getResources().getDisplayMetrics().density * v + 0.5f); }

    android.graphics.drawable.GradientDrawable roundRect(int color, float radiusDp) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    android.graphics.drawable.Drawable rippleBg(int color, float radiusDp) {
        return new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(0x1F000000), roundRect(color, radiusDp), null);
    }

    /* 标题栏右侧的小文字按钮 */
    TextView mkTextBtn(String s, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(14f);
        t.setTextColor(color);
        t.setPadding(dp(10), dp(8), dp(4), dp(8));
        t.setClickable(true);
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setColor(0x00000000);
        g.setCornerRadius(dp(12f));
        t.setBackground(new android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(0x223482FF), g, null));
        return t;
    }

    /* Miuix 风格大圆角按钮（16dp 圆角 + 水波纹） */
    TextView mkBtn2(String s, int bg, int fg) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(17f);
        t.setTextColor(fg);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setGravity(android.view.Gravity.CENTER);
        t.setClickable(true);
        t.setBackground(rippleBg(bg, 16f));
        return t;
    }

    /* ===== v8.1 设备适配校验（顶部"当前设备 / 系统"卡片 + 运行时白名单） ===== */

    String readSmall(String path) {
        try {
            FileInputStream in = new FileInputStream(path);
            byte[] b = new byte[256];
            int n = in.read(b);
            in.close();
            return n > 0 ? new String(b, 0, n, "UTF-8") : "";
        } catch (Throwable t) { return ""; }
    }

    /* 系统版本串：Build.DISPLAY 去掉机型前缀（"LIO-AN00 4.2.0.136(C00E136R5P4)" → "4.2.0.136(C00E136R5P4)"） */
    String sysVer() {
        String d = devDisplay;
        if (devModel.length() > 0 && d.startsWith(devModel + " ")) return d.substring(devModel.length() + 1);
        return d;
    }

    /* 读取当前机型/系统并校验白名单：LIO-AN00 + HarmonyOS 4.2.0.136 + API 31 + 内核 5.10.43 */
    void detectDevice() {
        String m = "", d = "", r = "";
        try { m = tidy(android.os.Build.MODEL); } catch (Throwable ignored) {}
        try { d = tidy(android.os.Build.DISPLAY); } catch (Throwable ignored) {}
        try { r = tidy(android.os.Build.VERSION.RELEASE); } catch (Throwable ignored) {}
        int sdk = 0;
        try { sdk = android.os.Build.VERSION.SDK_INT; } catch (Throwable ignored) {}
        String k = tidy(readSmall("/proc/sys/kernel/osrelease"));
        if (k.length() == 0) { try { k = tidy(System.getProperty("os.version")); } catch (Throwable ignored) {} }
        devModel = m; devDisplay = d; devRelease = r; devKernel = k; devSdk = sdk;
        StringBuilder w = new StringBuilder();
        if (!EXPECT_MODEL.equals(m))
            w.append("机型 ").append(m.length() == 0 ? "未知" : m).append(" ≠ ").append(EXPECT_MODEL).append("；");
        if (!d.startsWith(EXPECT_DISPLAY_PREFIX))
            w.append("系统 ").append(d.length() == 0 ? "未知" : d).append(" 不是 ").append(EXPECT_DISPLAY_PREFIX).append("…；");
        if (sdk != EXPECT_SDK)
            w.append("API ").append(sdk).append(" ≠ ").append(EXPECT_SDK).append("；");
        if (k.length() > 0 && !k.startsWith(EXPECT_KERNEL_PREFIX))
            w.append("内核 ").append(k).append(" ≠ ").append(EXPECT_KERNEL_PREFIX).append("；");
        devWhy = w.length() > 0 ? w.substring(0, w.length() - 1) : "";
        devOk = devWhy.length() == 0;
    }

    /* 把设备信息刷到顶部卡片（主线程） */
    void renderDevice() {
        final boolean ok = devOk;
        final String model = devModel, disp = devDisplay, rel = devRelease, ker = devKernel, why = devWhy;
        final int sdk = devSdk;
        final String brand;
        try { brand = tidy(android.os.Build.BRAND); } catch (Throwable t) { return; }
        h.post(() -> {
            if (tvDevBadge == null) return;
            tvDevBadge.setText(ok ? "已适配" : "不适配");
            tvDevBadge.setTextColor(ok ? 0xFF2BA471 : 0xFFE94634);
            tvDevBadge.setBackground(roundRect(ok ? 0xFFE6F7EE : 0xFFFDE7E5, 10f));
            tvDevLine1.setText((brand.length() > 0 && !model.startsWith(brand) ? brand + " " : "")
                + (model.length() > 0 ? model : "未知机型"));
            String sv = (model.length() > 0 && disp.startsWith(model + " ")) ? disp.substring(model.length() + 1) : disp;
            tvDevLine2.setText("系统 " + (sv.length() > 0 ? sv : "未知")
                + " · Android " + (rel.length() > 0 ? rel : "?") + " (API " + sdk + ")");
            if (ok) {
                tvDevLine3.setTextColor(0xFF8C93B0);
                tvDevLine3.setText("内核 " + (ker.length() > 0 ? ker : "未知")
                    + " · 适配目标 " + EXPECT_MODEL + " / 4.2.0.136");
            } else {
                tvDevLine3.setTextColor(0xFFE94634);
                tvDevLine3.setText("不适配：" + why + " → 拒绝执行");
            }
        });
    }

    /* ===== v8.1 执行步骤清单（替代原运行日志区） ===== */

    void setSteps(final String[] titles, final String[] times) {
        stepTitles = titles;
        stepState = new int[titles.length];
        stepDetail = new String[titles.length];
        stepBadge = new TextView[titles.length];
        stepLabel = new TextView[titles.length];
        stepStatus = new TextView[titles.length];
        stepDetailTv = new TextView[titles.length];
        stepTime = new TextView[titles.length];
        stepCur = -1;
        h.post(() -> {
            if (stepsBox == null) return;
            stepsBox.removeAllViews();
            for (int i = 0; i < titles.length; i++) {
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.VERTICAL);
                LinearLayout r1 = new LinearLayout(this);
                r1.setOrientation(LinearLayout.HORIZONTAL);
                r1.setGravity(android.view.Gravity.CENTER_VERTICAL);

                TextView badge = new TextView(this);
                badge.setGravity(android.view.Gravity.CENTER);
                badge.setTextSize(11f);
                badge.setTypeface(Typeface.DEFAULT_BOLD);
                r1.addView(badge, new LinearLayout.LayoutParams(dp(22), dp(22)));

                TextView label = new TextView(this);
                label.setText(titles[i]);
                label.setTextSize(14f);
                label.setPadding(dp(10), 0, dp(6), 0);
                r1.addView(label, new LinearLayout.LayoutParams(0, -2, 1f));

                /* v8.3: 默认耗时标注（10sp 淡灰，贴右侧状态前，不抢主标题） */
                TextView time = new TextView(this);
                time.setText(times != null && i < times.length ? times[i] : "");
                time.setTextSize(10f);
                time.setTextColor(0xFFB0B5C3);
                time.setPadding(0, 0, dp(6), 0);
                r1.addView(time, new LinearLayout.LayoutParams(-2, -2));

                TextView status = new TextView(this);
                status.setTextSize(12f);
                status.setGravity(android.view.Gravity.END);
                r1.addView(status, new LinearLayout.LayoutParams(-2, -2));
                row.addView(r1);

                TextView det = new TextView(this);
                det.setTextSize(11f);
                det.setPadding(dp(32), dp(1), 0, 0);
                det.setVisibility(View.GONE);
                row.addView(det);

                LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-1, -2);
                rlp.setMargins(0, dp(6), 0, dp(4));
                stepsBox.addView(row, rlp);

                stepBadge[i] = badge; stepLabel[i] = label;
                stepStatus[i] = status; stepDetailTv[i] = det; stepTime[i] = time;
                renderStep(i);
            }
        });
    }

    /* 更新第 idx 步状态（任意线程可调） */
    void step(int idx, int st, String detail) {
        if (stepState == null || idx < 0 || idx >= stepState.length) return;
        if (st == ST_RUNNING && stepCur >= 0 && stepCur != idx && stepState[stepCur] == ST_RUNNING) {
            /* 上一步还挂着「进行中」就直接进下一步 → 自动结掉，避免一直转 */
            final int prev = stepCur;
            stepState[prev] = ST_DONE;
            h.post(() -> renderStep(prev));
        }
        stepState[idx] = st;
        stepDetail[idx] = detail;
        if (st == ST_RUNNING) stepCur = idx;
        else if (stepCur == idx) stepCur = -1;
        final int i = idx;
        String stName = st == ST_RUNNING ? "进行中" : st == ST_DONE ? "完成" : st == ST_FAIL ? "失败"
            : st == ST_SKIP ? "跳过" : "待执行";
        say("[step] #" + (idx + 1) + " " + stName + " · " + (detail == null ? "" : detail));
        h.post(() -> renderStep(i));
    }

    void renderStep(int i) {
        if (stepBadge == null || stepBadge[i] == null) return;
        int st = stepState[i];
        int bgc, fgc, sc; String stTxt, bt;
        switch (st) {
            case ST_RUNNING: bgc = 0xFF3482FF; fgc = 0xFFFFFFFF; sc = 0xFF3482FF; stTxt = "进行中"; bt = String.valueOf(i + 1); break;
            case ST_DONE:    bgc = 0xFF2BA471; fgc = 0xFFFFFFFF; sc = 0xFF2BA471; stTxt = "完成";   bt = "✓"; break;
            case ST_FAIL:    bgc = 0xFFE94634; fgc = 0xFFFFFFFF; sc = 0xFFE94634; stTxt = "失败";   bt = "✕"; break;
            case ST_SKIP:    bgc = 0xFFF0F0F0; fgc = 0xFF8C93B0; sc = 0xFF8C93B0; stTxt = "跳过";   bt = "–"; break;
            default:         bgc = 0xFFF0F0F0; fgc = 0xFF8C93B0; sc = 0xFF8C93B0; stTxt = "待执行"; bt = String.valueOf(i + 1);
        }
        stepBadge[i].setBackground(roundRect(bgc, 11f));
        stepBadge[i].setTextColor(fgc);
        stepBadge[i].setText(bt);
        stepStatus[i].setText(stTxt);
        stepStatus[i].setTextColor(sc);
        stepLabel[i].setTextColor(st == ST_PENDING || st == ST_SKIP ? 0x99000000 : 0xFF000000);
        stepLabel[i].setTypeface(st == ST_RUNNING ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        String d = stepDetail[i];
        if (d != null && d.length() > 0) {
            stepDetailTv[i].setVisibility(View.VISIBLE);
            stepDetailTv[i].setText(d);
            stepDetailTv[i].setTextColor(st == ST_FAIL ? 0xFFE94634 : 0xFF8C93B0);
        } else {
            stepDetailTv[i].setVisibility(View.GONE);
        }
    }

    /* v8.3: 提权成功后自动打开 KernelSU 管理器（延迟 1.2s，让用户先看到 100% 完成） */
    void openKsuManager() {
        h.postDelayed(() -> {
            try {
                android.content.Intent i = getPackageManager().getLaunchIntentForPackage(KSU_MGR_PKG);
                if (i == null) { say("[i] 未安装 KernelSU 管理器（" + KSU_MGR_PKG + "），跳过自动打开"); return; }
                i.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
                say("[i] 已自动打开 KernelSU 管理器");
            } catch (Throwable t) {
                say("[i] 自动打开 KernelSU 管理器失败: " + t);
            }
        }, 1200);
    }

    /* 详细日志折叠 / 展开（展开高度 180dp，半格） */
    void toggleLog() {
        if (logScroll == null) return;
        boolean show = logScroll.getVisibility() != View.VISIBLE;
        logScroll.setVisibility(show ? View.VISIBLE : View.GONE);
        if (tvLogToggle != null) tvLogToggle.setText(show ? "收起 ▴" : "展开 ▾");
        if (show) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    void say(final String s) {
        lastSayAt = System.currentTimeMillis(); /* v9.11: 看门狗心跳（最近一次日志时间） */
        /* v5.6: 每行带时间戳 + 开机 uptime 秒（判断是否干净 boot 首跑的关键指标） */
        final String line = "[" + tsNow() + " u" + uptimeSec() + "s] " + s;
        /* v8.2: 从输出流里抓 loader 的 CFI 判决行 */
        if (s != null) {
            if (s.contains("cfi stage failed") || s.contains("misc_fops mismatch")) cfiStageFailed = true;
            if (s.contains("module loaded OK")) loaderModuleLoaded = true;
        }
        h.post(() -> {
            if (log != null) {
                /* v9.4: 界面日志 TextView 也封顶 —— 病态日志量大，控件文本无限涨会拖 UI */
                if (log.length() > 150000) {
                    String all2 = log.getText().toString();
                    int cut = all2.length() - 75000;
                    int nl = all2.indexOf('\n', cut);
                    log.setText(nl > 0 ? all2.substring(nl + 1) : all2.substring(cut));
                }
                log.append(line + "\n");
            }
            if (logScroll != null && logScroll.getVisibility() == View.VISIBLE)
                logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
        synchronized (diagAll) {
            diagAll.append(line).append("\n");
            /* v9.3: 病态日志防膨胀 —— 超上限砍掉最旧的一半 */
            if (diagAll.length() > DIAG_MAX_CHARS) {
                int cut = diagAll.length() - DIAG_MAX_CHARS / 2;
                int nl = diagAll.indexOf("\n", cut);
                diagAll.delete(0, nl > 0 ? nl + 1 : cut);
            }
        }
        /* v9.8: 写盘移出锁外 + 改异步。09:07 卡死病灶：say() 持着 diagAll 锁做 diag.log 写盘 + fd.sync()，
           存储 IO 一卡，s2 回显线程 / 800ms 轮询线程全在锁上等死 → 界面永远停在 68% "rootsvc 阶段"，
           而 exploit 其实已经成功跑完。现在调用方只入队，绝不阻塞；写盘由单独的 diag-w 线程做。 */
        startDiagWriter();
        diagQ.offer(line);
        /* v9.11: 写盘线程万一没了（异常退出）→ 队列积压就重新拉起写线程，日志不丢 */
        if (diagQ.size() > 500) { diagWStarted.set(false); startDiagWriter(); }
    }

    /* v9.8: 异步 diag.log 写入队列 + 唯一写线程（队列封顶 5 万行，满了丢新行，绝不反压业务线程） */
    static final java.util.concurrent.LinkedBlockingQueue<String> diagQ =
        new java.util.concurrent.LinkedBlockingQueue<>(50000);
    final java.util.concurrent.atomic.AtomicBoolean diagWStarted = new java.util.concurrent.atomic.AtomicBoolean(false);
    volatile long lastSayAt = 0; /* v9.11: 看门狗：最近一次 say() 的时间戳 */
    final java.util.concurrent.atomic.AtomicBoolean diagSyncBusy = new java.util.concurrent.atomic.AtomicBoolean(false);
    volatile boolean wdWarned = false;

    void startDiagWriter() {
        if (!diagWStarted.compareAndSet(false, true)) return;
        Thread w = new Thread(() -> {
            while (true) {
                String ln;
                try { ln = diagQ.take(); } catch (Throwable t) { continue; }
                try { android.util.Log.i("oneroot", ln); } catch (Throwable ignored) {}
                try {
                    /* v9.11: diag.log 改写到 APP 内部存储（/data/user/0/com.lio.oneroot/files/diag.log）。
                       09:56 病灶：exploit 把 SELinux 切 permissive 之后，APP 访问 /storage/emulated/0（FUSE）
                       会卡死：diag-w 写盘线程消失、worker 调 getExternalFilesDir() 也挂住（永远停在验证 root）。
                       内部目录 ext4 直连、不走 FUSE，不受影响。 */
                    java.io.File idir = new java.io.File(filesDirPath());
                    java.io.File dfile = new java.io.File(idir, "diag.log");
                    /* v9.3: diag.log 超 8MB 轮转成 diag.log.old（防空间被日志吃光） */
                    if (dfile.length() > DIAG_FILE_MAX) {
                        java.io.File old = new java.io.File(idir, "diag.log.old");
                        old.delete();
                        dfile.renameTo(old);
                    }
                    java.io.FileOutputStream fos = new java.io.FileOutputStream(dfile, true);
                    fos.write((ln + "\n").getBytes());
                    fos.flush();
                    fos.getFD().sync(); /* panic 时强制落盘，防止 page cache 回滚丢日志 */
                    fos.close();
                } catch (Throwable ignored) {}
            }
        }, "diag-w");
        w.setDaemon(true);
        w.start();
    }

    /* ==================== v8.5 日志目录：/sdcard/OneRoot/（App 自建文件夹，不再写 Download） ==================== */

    /* Shizuku 句柄（静默版：不打 [diag] 行） */
    IShizukuService zsvcQuiet() {
        try {
            if (!Shizuku.pingBinder()) return null;
            if (Shizuku.checkSelfPermission() != 0) return null;
            return IShizukuService.Stub.asInterface(Shizuku.getBinder());
        } catch (Throwable t) { return null; }
    }

    /* v9.11: 缓存「外部 files 目录」路径 —— exploit 之后 getExternalFilesDir() 会卡死（FUSE），
       进流程前先拿一次存成字符串，之后一律用缓存，不再实时调它 */
    /* v9.17: getFilesDir() 带锁（ContextImpl.mSync）—— 12:11 场 diag-w 线程死在 getFilesDir 的 access() 里、把锁带走，
       之后 worker 的 savePlanStats → getFilesDir 永远等锁 → 战绩 / 成功日志 全丢。
       改成启动时缓存路径，热路径一律 filesDirPath()，不再调 getFilesDir()。 */
    volatile String filesDirCache = null;
    String filesDirPath() {
        String p = filesDirCache;
        if (p == null) {
            try { p = getFilesDir().getAbsolutePath(); } catch (Throwable t) { p = "/data/user/0/" + getPackageName() + "/files"; }
            filesDirCache = p;
        }
        return p;
    }

    volatile String extFilesCache = null;
    String extFilesPath() {
        String s = extFilesCache;
        if (s != null) return s;
        try {
            java.io.File f = getExternalFilesDir(null);
            if (f != null) s = f.getAbsolutePath();
        } catch (Throwable ignored) {}
        if (s != null) extFilesCache = s;
        return s;
    }

    /* 存一份到用户目录 /sdcard/OneRoot/<name>（v9.11: App 自己不再直写 /sdcard —— exploit 后 FUSE 会卡死；
       先写内部目录垫底，再让 shell/su/hu 代推）：
       ① Shizuku shell 经 stdin 推（zdeploy，不读 app 内部路径）② su cp ③ hu cp
       成功返回 /sdcard/OneRoot/<name>；全失败返回 null（此时内部目录那份还在） */
    String saveToUserDir(String name, String content) {
        String tmpPath = filesDirPath() + "/logs/" + name;
        File tmp = new File(tmpPath);
        try {
            tmp.getParentFile().mkdirs();
            FileOutputStream o = new FileOutputStream(tmp);
            o.write(content.getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) {}
        String dst = LOG_DIR + "/" + name;
        /* ① Shizuku shell 经 stdin 推文件（不读 app 内部路径，也不走 app 的 FUSE） */
        try {
            IShizukuService svc = zsvcQuiet();
            if (svc != null) {
                zdeploy(svc, tmp, dst);
                return dst;
            }
        } catch (Throwable ignored) {}
        /* ② su */
        try {
            String su = suBin();
            if (su != null && sh(8000, su, "-c", "mkdir -p " + LOG_DIR + " && cp '" + tmpPath + "' '" + dst + "'") == 0)
                return dst;
        } catch (Throwable ignored) {}
        /* ③ hu relay */
        try {
            File hu = new File(pl, "hu");
            if (hu.exists() && sh(5000, hu.getPath(), "-c", "mkdir -p " + LOG_DIR + " && cp '" + tmpPath + "' '" + dst + "'") == 0)
                return dst;
        } catch (Throwable ignored) {}
        return null;
    }

    /* ==================== v8.0 日志功能 ==================== */

    /* 自动保存：每次一键提权结束（成功/失败）把本次全量日志另存一份到
       /sdcard/OneRoot/oneroot-<时间>-成功|失败.log（App 自建文件夹；写不进时落 app 外部 files/logs/ 兜底） */
    void autoSaveRunLog(boolean ok) {
        /* v9.11: 独立线程做保存 —— 万一此时外部存储仍卡着，也只卡这个线程，不拖住流程/界面 */
        Thread t = new Thread(() -> {
            try {
                String name = "oneroot-" + new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
                    .format(new java.util.Date()) + (ok ? "-成功" : "-失败") + ".log";
                String content;
                synchronized (diagAll) { content = diagAll.toString(); }
                String loc = saveToUserDir(name, content);
                if (loc == null) {
                    loc = filesDirPath() + "/logs/" + name + "（/sdcard/OneRoot 写不进，落 APP 内部目录）";
                }
                say("[日志] 已自动保存本次日志 → " + loc);
            } catch (Throwable t2) {
                say("[日志] 自动保存失败: " + t2);
            }
        }, "autosave");
        t.setDaemon(true);
        t.start();
    }

    /* 手动另存：SAF 文件选择器，让用户选任意位置（云盘/下载/其他目录） */
    void manualSaveLog() {
        try {
            android.content.Intent i = new android.content.Intent(android.content.Intent.ACTION_CREATE_DOCUMENT);
            i.addCategory(android.content.Intent.CATEGORY_OPENABLE);
            i.setType("text/plain");
            i.putExtra(android.content.Intent.EXTRA_TITLE,
                "oneroot-日志-" + new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
                    .format(new java.util.Date()) + ".log");
            startActivityForResult(i, REQ_SAVE_LOG);
        } catch (Throwable t) {
            say("[日志] 打开保存对话框失败: " + t);
        }
    }

    @Override protected void onActivityResult(int req, int res, android.content.Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_SAVE_LOG) return;
        if (res != RESULT_OK || data == null || data.getData() == null) {
            say("[日志] 已取消手动另存");
            return;
        }
        try {
            String content;
            synchronized (diagAll) { content = diagAll.toString(); }
            OutputStream os = getContentResolver().openOutputStream(data.getData());
            os.write(content.getBytes("UTF-8"));
            os.flush();
            os.close();
            say("[日志] 已手动另存到所选位置（" + content.length() + " 字符）");
        } catch (Throwable t) {
            say("[日志] 手动另存失败: " + t);
        }
    }

    /* 状态卡片底部那一行：Shizuku 在线/授权 + KernelSU 是否已激活（onResume 时刷新） */
    void refreshStat() {
        new Thread(() -> {
            boolean sz = false; int perm = -2;
            try { sz = Shizuku.pingBinder(); if (sz) perm = Shizuku.checkSelfPermission(); } catch (Throwable ignored) {}
            String ksu = "未加载";
            try {
                /* v9.5: 走 sh2Raw —— 不经过 [cmd:sh2] 日志包装（refreshStat 每次 onResume 都会跑，防止日志噪音） */
                String m = sh2Raw(8000, "sh", "-c", "grep -c '^kernelsu ' /proc/modules 2>/dev/null");
                if (m != null && m.trim().startsWith("1")) ksu = "越狱模式已激活";
            } catch (Throwable ignored) {}
            final String s = "Shizuku: " + (sz ? (perm == 0 ? "在线 · 已授权" : "在线 · 未授权") : "离线")
                + "   |   KernelSU: " + ksu;
            h.post(() -> { if (tvStat != null) tvStat.setText(s); });
        }, "stat").start();
    }

    @Override protected void onResume() {
        super.onResume();
        refreshStat();
    }

    /* v5.5: 进度百分比（UI 实时显示，卡死时停在最后一步即卡点）
       v8.0: 同时写 runResult（100→成功 1 / 0→失败 2），供 doRoot finally 自动存日志 */
    void setProg(final int p, final String stage) {
        if (p >= 100) runResult = 1;
        else if (p <= 0) runResult = 2;
        /* v8.1: 步骤清单兜底 —— 失败时把正在跑的步骤标红，100% 时标完成 */
        if (stepCur >= 0 && stepState != null && stepCur < stepState.length && stepState[stepCur] == ST_RUNNING) {
            if (p <= 0) {
                String d = stepDetail[stepCur];
                step(stepCur, ST_FAIL, d == null || d.length() == 0 ? "失败（展开详细日志看原因）" : d);
            } else if (p >= 100) {
                step(stepCur, ST_DONE, stepDetail[stepCur]);
            }
        }
        h.post(() -> {
            pb.setProgress(p);
            tvPct.setText(p + "%");
            tvPct.setTextColor(p <= 0 ? 0xFFE94634 : 0xFF3482FF);
            tvStage.setText(stage == null ? "" : stage);
        });
    }

    /* v9.11: 看门狗 —— 任务在跑却 45 秒没有任何新日志 → 提示一次（不打断，不自动重启） */
    void startWatchdog() {
        Thread t = new Thread(() -> {
            while (true) {
                try { Thread.sleep(5000); } catch (Throwable ignored) { continue; }
                try {
                    if (!busy.get()) { wdWarned = false; continue; }
                    long last = lastSayAt;
                    if (last <= 0) continue;
                    long silent = System.currentTimeMillis() - last;
                    if (silent > 45000 && !wdWarned) {
                        wdWarned = true;
                        say("[!] 已经 " + (silent / 1000) + " 秒没有新日志 —— 流程疑似卡住（可点【重启】）");
                    } else if (silent < 45000) {
                        wdWarned = false;
                    }
                } catch (Throwable ignored) {}
            }
        }, "wd");
        t.setDaemon(true);
        t.start();
    }

    interface Job { void run() throws Exception; }

    void runBg(Job job) {
        if (!busy.compareAndSet(false, true)) { say("[!] 有任务在跑，等它结束"); return; }
        new Thread(() -> {
            try { job.run(); } catch (Throwable t) {
                say("[E-EX] 异常: " + t);
                /* v8.1: 未捕获异常 → 把正在跑的步骤标红，避免一直「进行中」 */
                if (stepCur >= 0 && stepState != null && stepCur < stepState.length && stepState[stepCur] == ST_RUNNING)
                    step(stepCur, ST_FAIL, "异常: " + t);
            } finally { busy.set(false); }
        }, "worker").start();
    }

    /* v6.1: 等上一个任务收尾后再跑（Shizuku 授权回调可能紧跟 doRoot 返回，避免撞 busy 被吞） */
    void runBgWhenIdle(Job job, int attempt) {
        if (busy.get() && attempt < 50) {
            h.postDelayed(() -> runBgWhenIdle(job, attempt + 1), 200);
            return;
        }
        runBg(job);
    }

    /* ==================== payload 部署（app 域 assets → filesDir） ==================== */

    void unpack(String asset, File out) throws Exception {
        File dir = out.getParentFile();
        if (dir != null) dir.mkdirs();
        try (InputStream in = getAssets().open(asset);
             OutputStream o = new FileOutputStream(out)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
        }
    }

    /* v8.8: 校验一个 payload 目录 —— PAYLOAD_FILES 全部要在、字节数要等于 PAYLOAD_SIZES；返回 null=OK，否则问题描述 */
    String payloadBad(File dir) {
        if (PAYLOAD_FILES.length != PAYLOAD_SIZES.length) return "清单长度不一致";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < PAYLOAD_FILES.length; i++) {
            File f = new File(dir, PAYLOAD_FILES[i]);
            if (!f.exists()) sb.append(PAYLOAD_FILES[i]).append(" 缺失 ");
            else if (f.length() != PAYLOAD_SIZES[i])
                sb.append(PAYLOAD_FILES[i]).append(" ").append(f.length()).append("B≠").append(PAYLOAD_SIZES[i]).append("B ");
        }
        return sb.length() == 0 ? null : sb.toString().trim();
    }

    void ensurePayload() throws Exception {
        File ready = new File(pl, ".ready");
        File cveF = new File(pl, "cve.so");
        if (ready.exists() && cveF.exists() && cveF.length() != CVE_SIZE) {
            say("[!] 内部弹药旧版（" + cveF.length() + "B ≠ " + CVE_SIZE + "B）[E-PAYLOAD-OLD] —— 重解压");
            ready.delete();
        }
        File verF = new File(pl, ".ver");
        if (ready.exists() && !PAYLOAD_VER.equals(readTxt(verF))) {
            say("[!] 内部 payload 旧版（" + readTxt(verF) + " → " + PAYLOAD_VER + "）—— 重解压");
            ready.delete();
        }
        if (ready.exists() && cveF.exists()) {
            String bad = payloadBad(pl);   /* v8.8: 不能只看 cve.so —— 全部文件都要在、大小都要对 */
            if (bad != null) { say("[!] 内部 payload 校验不过（" + bad + "）—— 重新解压"); ready.delete(); }
        }
        if (ready.exists() && cveF.exists()) {
            say("[i] payload 已就绪（" + PAYLOAD_FILES.length + " 个文件校验通过）");
        } else {
            say("[*] 解压 payload ...");
            delTree(pl); /* v7.0: 旧版残留（magisk-adb 等）一并清掉 */
            pl.mkdirs();
            for (String f : PAYLOAD_FILES) unpack(f, new File(pl, f));
            sh(60000, "/system/bin/chmod", "-R", "755", pl.getPath());
            ready.delete();
            ready.createNewFile();
            writeTxt(verF, PAYLOAD_VER);
            String bad = payloadBad(pl);
            if (bad != null) throw new Exception("内部 payload 解压后仍不完整（" + bad + "）");
            say("[OK] payload 就绪（" + PAYLOAD_FILES.length + " 个文件校验通过，cve.so " + cveF.length() + "B）");
        }
        /* v5.5.3: 外部 payload 副本（shell 域可读 = 部署 cp 源，绕开 binder 管道卡死） */
        String ep = extFilesPath();
        if (ep == null) { try { ep = getExternalFilesDir(null).getAbsolutePath(); } catch (Throwable ignored) {} }
        File plex = ep == null ? new File(filesDirPath(), "payload_ext") : new File(ep, "payload");
        File extReady = new File(plex, ".ready");
        File extCve = new File(plex, "cve.so");
        File extVer = new File(plex, ".ver");
        boolean extOk = extReady.exists() && extCve.exists() && extCve.length() == CVE_SIZE
            && PAYLOAD_VER.equals(readTxt(extVer)) && payloadBad(plex) == null;
        if (!extOk) {
            say("[*] 同步外部 payload（部署 cp 源）...");
            delTree(plex);
            plex.mkdirs();
            for (String f : PAYLOAD_FILES) unpack(f, new File(plex, f));
            extReady.delete();
            extReady.createNewFile();
            writeTxt(extVer, PAYLOAD_VER);
            String extBad = payloadBad(plex);
            if (extBad != null) throw new Exception("外部 payload 同步后仍不完整（" + extBad + "）");
        }
        /* v9.5: 清掉老版本留在 payload/ 里的同名标记（v9.4 起 .attempt_boot_id 在 getFilesDir() 根目录） */
        new File(pl, ATTEMPT_MARK).delete();
    }

    String readTxt(File f) {
        try {
            if (!f.exists()) return "";
            byte[] b = new byte[(int) f.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            int n = in.read(b);
            in.close();
            return n > 0 ? new String(b, 0, n, "UTF-8").trim() : "";
        } catch (Throwable t) { return ""; }
    }

    void writeTxt(File f, String s) {
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(f);
            o.write(s.getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) {}
    }

    /* v7.0: 递归删目录（清理旧版 payload 残留） */
    void delTree(File f) {
        try {
            File[] cs = f.listFiles();
            if (cs != null) for (File c : cs) delTree(c);
            f.delete();
        } catch (Throwable ignored) {}
    }

    /* v9.1: 病态日志的裁剪工具 —— 折成一行、过长截断 */
    String clipLog(String s) {
        if (s == null) return "null";
        String one = s.replace("\r", "").replace("\n", " ⏎ ");
        return one.length() <= 1500 ? one : one.substring(0, 1500) + " …(共" + one.length() + "字)";
    }

    /* v9.1: 病态日志 —— 把当前设备/系统/环境里能读到的「它自己的东西」全部写进日志 */
    void logEnvSnapshot(IShizukuService svc) {
        try {
            android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            say("[env] app=" + getPackageName() + " v" + pi.versionName + " (" + pi.versionCode + ")"
                + " | pid=" + android.os.Process.myPid() + " | uid=" + android.os.Process.myUid()
                + " | files=" + filesDirPath());
        } catch (Throwable t) { say("[env] 包信息读取失败: " + t); }
        say("[env] 机型=" + android.os.Build.MODEL + " | 品牌=" + android.os.Build.BRAND
            + " | 设备=" + android.os.Build.DEVICE + " | 系统=" + android.os.Build.DISPLAY
            + " | Android " + android.os.Build.VERSION.RELEASE + " API " + android.os.Build.VERSION.SDK_INT
            + " | ABI=" + (android.os.Build.SUPPORTED_ABIS.length > 0 ? android.os.Build.SUPPORTED_ABIS[0] : "?")
            + " | 内核=" + System.getProperty("os.version"));
        say("[env] boot_id=" + bootId() + " | 开机=" + uptimeSec() + "s | 本次开机已试过=" + triedThisBoot()
            + " | loadHung=" + loadHungThisBoot() + " | Shizuku=" + shizukuState());
        try {
            say("[env] getprop: model=" + tidy(sh2(3000, "getprop", "ro.product.model"))
                + " | display=" + tidy(sh2(3000, "getprop", "ro.build.display.id"))
                + " | release=" + tidy(sh2(3000, "getprop", "ro.build.version.release"))
                + " | sdk=" + tidy(sh2(3000, "getprop", "ro.build.version.sdk")));
            say("[env] /proc/modules kernelsu: " + clipLog(tidy(sh2(3000, "sh", "-c",
                "grep '^kernelsu ' /proc/modules 2>/dev/null || echo (无)"))));
            say("[env] kptr_restrict=" + tidy(sh2(3000, "cat", "/proc/sys/kernel/kptr_restrict"))
                + " | randomize_va_space=" + tidy(sh2(3000, "cat", "/proc/sys/kernel/randomize_va_space")));
            say("[env] KernelSU 管理器: " + clipLog(tidy(sh2(3000, "sh", "-c",
                "dumpsys package " + KSU_MGR_PKG + " 2>/dev/null | grep -m1 userId= || echo (未安装)"))));
            String pb = payloadBad(pl);
            say("[env] payloadBad(内部)=" + (pb == null ? "OK" : pb));
        } catch (Throwable t) { say("[env] sh2 读环境异常: " + t); }
        if (svc != null) {
            try {
                say("[env] /data/local/tmp: " + clipLog(tidy(zsh2(svc, "ls -la /data/local/tmp 2>&1 | head -40"))));
                say("[env] /dev/ashmem*: " + clipLog(tidy(zsh2(svc, "ls -l /dev 2>/dev/null | grep ashmem || echo (无)"))));
                say("[env] /dev/.hagisk_dev: " + clipLog(tidy(zsh2(svc, "ls -la /dev/.hagisk_dev 2>&1 | head -10"))));
                say("[env] /data/adb: " + clipLog(tidy(zsh2(svc, "ls -la /data/adb 2>&1 | head -20"))));
                say("[env] SELinux=" + tidy(zsh2(svc, "getenforce 2>&1"))
                    + " | sig_enforce=" + tidy(zsh2(svc, "cat /sys/module/module/parameters/sig_enforce 2>&1")));
            } catch (Throwable t) { say("[env] zsh2 读环境异常: " + t); }
        } else {
            say("[env] Shizuku 离线 —— 跳过 shell 域环境项");
        }
        try {
            File[] fs = pl.listFiles();
            StringBuilder sb = new StringBuilder();
            if (fs != null) for (File f : fs) sb.append(f.getName()).append(f.isDirectory() ? "/ " : "(" + f.length() + "B) ");
            say("[env] payload 目录=" + pl.getPath() + " : " + sb);
        } catch (Throwable t) { say("[env] payload 列目录失败: " + t); }
    }

    /* ==================== app 域本地执行 ==================== */

    /* v9.1: 病态日志 —— 每条 app 域命令进出都写日志 */
    int sh(long timeoutMs, String... cmd) throws Exception {
        say("[cmd:sh] (" + timeoutMs + "ms) $ " + clipLog(java.util.Arrays.toString(cmd)));
        long t0 = System.currentTimeMillis();
        int rc = shRaw(timeoutMs, cmd);
        say("[cmd:sh] ← rc=" + rc + " (" + (System.currentTimeMillis() - t0) + "ms)");
        return rc;
    }

    int shRaw(long timeoutMs, String... cmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        return runPb(pb, timeoutMs);
    }

    int runPb(ProcessBuilder pb, long timeoutMs) throws Exception {
        Process p = pb.start();
        BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
        Thread t = new Thread(() -> {
            try {
                String line;
                while ((line = r.readLine()) != null) say(line);
            } catch (Exception ignored) {}
        });
        t.start();
        long dl = System.currentTimeMillis() + timeoutMs;
        while (t.isAlive()) {
            if (System.currentTimeMillis() > dl) {
                p.destroyForcibly();
                say("[!] 命令超时");
                return -99;
            }
            Thread.sleep(200);
        }
        try {
            if (!p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                /* v9.3: waitFor 也设上限 —— reader 已 EOF 正常是马上返回 */
                p.destroyForcibly();
                say("[!] 命令收尾超时");
                return -99;
            }
            return p.exitValue();
        } catch (Exception e) { return -98; }
    }

    /* 静默执行取输出 */
    String sh2(long timeoutMs, String... cmd) {
        say("[cmd:sh2] (" + timeoutMs + "ms) $ " + clipLog(java.util.Arrays.toString(cmd)));
        long t0 = System.currentTimeMillis();
        String r = sh2Raw(timeoutMs, cmd);
        say("[cmd:sh2] ← " + (System.currentTimeMillis() - t0) + "ms · " + (r == null ? "null/异常" : r.length() + "字符"));
        if (r != null && r.length() > 0) say("[out:sh2] " + clipLog(r));
        return r;
    }

    String sh2Raw(long timeoutMs, String... cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            final Process p = pb.start();
            final BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            final StringBuilder sb = new StringBuilder();
            Thread rt = new Thread(() -> {
                try {
                    String line;
                    while ((line = r.readLine()) != null) sb.append(line).append("\n");
                } catch (Throwable ignored) {}
            }, "sh2-r");
            rt.setDaemon(true);
            rt.start();
            rt.join(timeoutMs);
            if (rt.isAlive()) {
                /* v9.3: reader 超时 —— 之前 readLine 阻塞没超时，一条挂住的 app 域命令能把 worker 永远卡住 */
                try { p.destroyForcibly(); } catch (Throwable ignored) {}
                return null;
            }
            /* v9.3: waitFor 也设上限（reader 已 EOF，正常马上返回） */
            if (!p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                try { p.destroyForcibly(); } catch (Throwable ignored) {}
            }
            return sb.toString();
        } catch (Throwable t) { return null; }
    }

    String suBin() {
        String[] cands = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su"};
        for (String s : cands) {
            if (new File(s).exists()) return s;
        }
        return null;
    }

    /* ==================== Shizuku 通道（shell 域） ==================== */

    /* v6.1: Shizuku 状态/权限三态检测文案（pingBinder + checkSelfPermission） */
    String shizukuState() {
        boolean ping = false;
        try { ping = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        if (!ping) return "离线（Shizuku server 未启动）";
        int p;
        try { p = Shizuku.checkSelfPermission(); } catch (Throwable t) { return "在线 | 权限=未知(" + t.getClass().getSimpleName() + ")"; }
        if (p == 0) return "在线 | 权限=已授权";
        if (p == -1) return "在线 | 权限=未授权（点【一键提权】会弹窗请求）";
        return "在线 | 权限=未授权(" + p + ")";
    }

    /* 取已授权的 Shizuku 服务句柄；未连/未授权返回 null */
    IShizukuService zsvc() {
        try {
            boolean ping = Shizuku.pingBinder();
            say("[diag] pingBinder=" + ping);
            if (!ping) return null;
            int p = Shizuku.checkSelfPermission();
            say("[diag] checkSelfPermission=" + p + " (0=已授权)");
            if (p != 0) return null; // 0 = PERMISSION_GRANTED
            IShizukuService s = IShizukuService.Stub.asInterface(Shizuku.getBinder());
            say("[diag] asInterface=" + (s != null));
            return s;
        } catch (Throwable t) {
            say("[diag] zsvc 异常: " + t);
            return null;
        }
    }

    /* Shizuku shell 执行，输出进日志区 */
    int zsh(long timeoutMs, IShizukuService svc, String cmd) throws Exception {
        say("[cmd:zsh] (" + timeoutMs + "ms) $ " + clipLog(cmd));
        long t0 = System.currentTimeMillis();
        int rc = zshRaw(timeoutMs, svc, cmd);
        say("[cmd:zsh] ← rc=" + rc + " (" + (System.currentTimeMillis() - t0) + "ms)");
        return rc;
    }

    int zshRaw(long timeoutMs, IShizukuService svc, String cmd) throws Exception {
        IRemoteProcess rp = svc.newProcess(
            new String[]{"/system/bin/sh", "-c", cmd}, null, "/");
        BufferedReader r = new BufferedReader(new InputStreamReader(
            new ParcelFileDescriptor.AutoCloseInputStream(rp.getInputStream())));
        Thread t = new Thread(() -> {
            try {
                String line;
                while ((line = r.readLine()) != null) say(line);
            } catch (Throwable ignored) {}
        });
        t.start();
        long dl = System.currentTimeMillis() + timeoutMs;
        while (t.isAlive()) {
            if (System.currentTimeMillis() > dl) {
                try { rp.destroy(); } catch (Throwable ignored) {}
                say("[!] Shizuku 命令超时");
                return -99;
            }
            Thread.sleep(200);
        }
        /* v8.4: reader 结束后 rp.waitFor() 也要有截止时间（之前无超时 —— 远端不退就永远卡住） */
        final IRemoteProcess frp = rp;
        final int[] rcBox = {-98};
        Thread wt = new Thread(() -> { try { rcBox[0] = frp.waitFor(); } catch (Throwable ignored) {} }, "zsh-w");
        wt.setDaemon(true);
        wt.start();
        wt.join(Math.max(1000, dl - System.currentTimeMillis()));
        if (wt.isAlive()) {
            try { rp.destroy(); } catch (Throwable ignored) {}
            say("[!] Shizuku 命令超时");
            return -99;
        }
        return rcBox[0];
    }

    /* Shizuku shell 静默取输出（v8.4: 加 15s 超时，避免远端不回包时永久卡死） */
    String zsh2(IShizukuService svc, String cmd) { return zsh2t(svc, cmd, 15000); }

    String zsh2t(IShizukuService svc, String cmd, long timeoutMs) {
        say("[cmd:zsh2] (" + timeoutMs + "ms) $ " + clipLog(cmd));
        long t0 = System.currentTimeMillis();
        String r = zsh2tRaw(svc, cmd, timeoutMs);
        say("[cmd:zsh2] ← " + (System.currentTimeMillis() - t0) + "ms · " + (r == null ? "null/超时" : r.length() + "字符"));
        if (r != null && r.length() > 0) say("[out:zsh2] " + clipLog(r));
        return r;
    }

    String zsh2tRaw(IShizukuService svc, String cmd, long timeoutMs) {
        try {
            final IRemoteProcess rp = svc.newProcess(
                new String[]{"/system/bin/sh", "-c", cmd}, null, "/");
            final InputStream is = new ParcelFileDescriptor.AutoCloseInputStream(rp.getInputStream());
            final StringBuilder sb = new StringBuilder();
            Thread rt = new Thread(() -> {
                try {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) > 0) sb.append(new String(buf, 0, n));
                } catch (Throwable ignored) {}
            }, "zsh2-r");
            rt.setDaemon(true);
            rt.start();
            rt.join(timeoutMs);
            if (rt.isAlive()) {
                try { rp.destroy(); } catch (Throwable ignored) {}
                return null;
            }
            /* v8.10: waitFor 也要有截止时间 —— 之前无超时，等回执卡住会让 zsh2 永远不返回（界面干等） */
            final IRemoteProcess frp = rp;
            Thread wt = new Thread(() -> { try { frp.waitFor(); } catch (Throwable ignored) {} }, "zsh2-w");
            wt.setDaemon(true);
            wt.start();
            wt.join(3000);
            if (wt.isAlive()) { try { rp.destroy(); } catch (Throwable ignored) {} }
            return sb.toString();
        } catch (Throwable t) { return null; }
    }

    /* 经 Shizuku binder 管道把本地文件写到目标路径（app 读自身文件 → cat 落盘 shell 域） */
    void zdeploy(IShizukuService svc, File src, String dst) throws Exception {
        IRemoteProcess rp = svc.newProcess(
            new String[]{"/system/bin/sh", "-c", "cat > '" + dst + "'"}, null, "/");
        OutputStream os = new FileOutputStream(rp.getOutputStream().getFileDescriptor());
        InputStream in = new FileInputStream(src);
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
        os.flush();
        os.close();
        in.close();
        int rc = rp.waitFor();
        if (rc != 0) throw new Exception("部署失败 " + dst + " rc=" + rc);
    }

    /* v8.8: shell 域部署校验 —— [0]=文件问题(缺失/大小不符，null=OK)  [1]=权限问题(不可执行，null=OK) */
    String[] deployVerify(IShizukuService svc) {
        StringBuilder sb = new StringBuilder();
        sb.append("cd ").append(WD).append(" 2>/dev/null || { echo 'F 目录").append(WD).append("不存在'; exit 0; }; ");
        for (int i = 0; i < PAYLOAD_FILES.length; i++) {
            String f = PAYLOAD_FILES[i];
            long sz = PAYLOAD_SIZES[i];
            sb.append("if [ ! -f ").append(f).append(" ]; then echo 'F ").append(f).append(" 缺失'; else s=$(wc -c < ")
              .append(f).append(" | tr -d ' '); [ \"$s\" = \"").append(sz).append("\" ] || echo \"F ").append(f)
              .append(" $s≠").append(sz).append("\"; fi; ");
            sb.append("[ -x ").append(f).append(" ] || echo 'P ").append(f).append(" 不可执行'; ");
        }
        String out = zsh2(svc, sb.toString());
        StringBuilder fileBad = new StringBuilder(), permBad = new StringBuilder();
        if (out != null) {
            for (String ln : out.split("\n")) {
                ln = ln.trim();
                if (ln.startsWith("F ")) fileBad.append(ln.substring(2)).append("; ");
                else if (ln.startsWith("P ")) permBad.append(ln.substring(2)).append("; ");
            }
        } else {
            fileBad.append("校验命令无输出 ");
        }
        return new String[]{
            fileBad.length() == 0 ? null : fileBad.toString().trim(),
            permBad.length() == 0 ? null : permBad.toString().trim()
        };
    }

    /* v9.0: Shizuku 通道全流程：预铺检查/部署 → deployVerify → exploit → hu 验 root → doKsuShizuku */
    void doRootShizuku(IShizukuService svc) throws Exception {
        setProg(10, "Shizuku 通道");
        step(2, ST_RUNNING, "检查预铺 / 部署 payload ...");
        String probe = zsh2(svc, "wc -c < " + WD + "/cve.so 2>/dev/null | tr -d ' '");
        boolean pre = (probe != null && probe.trim().equals(String.valueOf(CVE_SIZE)));
        /* v9.15: 方案二弹药 cve2.so 也要在 */
        String probe2 = zsh2(svc, "wc -c < " + WD + "/cve2.so 2>/dev/null | tr -d ' '");
        if (pre && (probe2 == null || !probe2.trim().equals(String.valueOf(CVE2_SIZE)))) {
            say("[!] 预铺缺 方案二弹药 cve2.so（" + (probe2 == null ? "" : probe2.trim()) + "B）—— 重新部署");
            pre = false;
        }
        if (pre) {
            /* v5.9: 预铺的 .ver 必须与当前 APK 的 PAYLOAD_VER 一致，否则旧脚本（如 zygisk 强制 0 的 setup2.sh）会被继续使用 */
            String wdv = zsh2(svc, "cat " + WD + "/.ver 2>/dev/null");
            if (wdv == null || !wdv.trim().equals(PAYLOAD_VER)) {
                say("[!] 预铺 payload 版本旧（" + (wdv == null ? "" : wdv.trim()) + " → " + PAYLOAD_VER + "）—— 重新部署");
                pre = false;
            }
        }
        if (pre) {
            /* v7.0: 只校验 ksu 激活包在不在 */
            String kp = zsh2(svc, "wc -c < " + WD + "/ksu/load_ko_lio_tas 2>/dev/null | tr -d ' '");
            if (kp == null || kp.trim().isEmpty() || kp.trim().equals("0")) {
                say("[!] 预铺缺 ksu 激活包 —— 重新部署");
                pre = false;
            }
        }
        if (pre) {
            say("[i] payload 已预铺且弹药新版（跳过部署）");
            setProg(18, "部署完成");
            step(2, ST_DONE, "已预铺（跳过部署）");
        } else {
            if (probe != null && probe.trim().length() > 0)
                say("[!] 预铺弹药旧版/不完整（cve.so=" + probe.trim() + "B）[E-S1-OLD] —— 重新部署");
            say("[S1/5] 部署 payload（shell 域本地 cp，不走管道）...");
            setProg(12, "部署 payload");
            zsh(60000, svc, "rm -rf " + WD + "; mkdir -p " + WD + "; " +
                "cp " + PLEX + "/cve.so " + PLEX + "/cve2.so " + PLEX + "/hu " + PLEX + "/.ver " + WD + "/; " +
                "cp -r " + PLEX + "/ksu " + WD + "/ksu");
            setProg(18, "部署完成，校验");
        }
        say("[i] chmod ...");
        zsh(30000, svc, "chmod -R 755 " + WD);
        /* v8.11: 清掉以前每次 exploit 留下的 cve-exp64-<pid>-1 临时文件（每个 2.1MB，之前从没清过，会一直攒） */
        zsh(15000, svc, "rm -f /data/local/tmp/cve-exp64-* 2>/dev/null");
        /* v8.8: 部署后全量校验 —— 9 个文件在不在 / 大小对不对 / 可不可执行 */
        String[] dc = deployVerify(svc);
        if (dc[0] != null) {
            fail(svc, 2, "E-S1-DEPLOY", "文件校验失败：" + dc[0] + " —— 检查外部 payload / 存储空间", "部署文件校验失败", false);
            return;
        }
        if (dc[1] != null) {
            fail(svc, 2, "E-S1-PERM", "权限校验失败（不可执行）：" + dc[1], "部署权限校验失败", false);
            return;
        }
        say("[OK] 部署完成（" + PAYLOAD_FILES.length + " 个文件 + 权限 校验通过，cve.so " + CVE_SIZE + "B）");
        step(2, ST_DONE, "部署完成（" + PAYLOAD_FILES.length + " 个文件 + 权限 已校验）");
        syncDiag(svc);

        say("[S2/5] exploit 提权（shell 域，与电脑侧同款弹药）...");
        setProg(22, "exploit 启动");
        step(3, ST_RUNNING, "exploit（CVE-2026-43499）...");
        /* v8.0: 通道体检 —— 上次 Shizuku 通道失败时 exploit 里 free3 读不到（/proc/buddyinfo），
           这里先打一发对照：Shizuku 子进程的 ulimit -n 与 buddyinfo 是否可读 */
        try {
            String diagS = zsh2(svc, "echo ulimit=$(ulimit -n 2>&1); head -c 160 /proc/buddyinfo 2>&1 | head -1");
            if (diagS != null) {
                for (String ln : diagS.split("\n")) if (ln.trim().length() > 0) say("[S2-diag] " + ln.trim());
            }
        } catch (Throwable ignored) {}
        final String cveSo = (planChoice == 2) ? "cve2.so" : "cve.so"; /* v9.15: 方案一=cve.so(repro) / 方案二=cve2.so(华子) */
        say("[i] S2 用 " + cveSo + "（" + planName() + "）");
        final String s2cmd = "ulimit -n 65536 2>/dev/null; rm -f " + EXP_LOG + "; cd " + WD + " && rm -f .cve_miscfops_poison exp.log && " +
            TAG_ENV + " LD_PRELOAD=" + WD + "/" + cveSo + " EXP_LOG=1 TMPDIR=/data/local/tmp /system/bin/true 2>&1";
        final AtomicBoolean s2done = new AtomicBoolean(false);
        final int[] s2rc = {0};
        new Thread(() -> {
            try { s2rc[0] = zsh(150000, svc, s2cmd); } catch (Throwable t) { s2rc[0] = -97; }
            s2done.set(true);
        }, "s2").start();
        while (!s2done.get()) {
            Thread.sleep(800);
            String tail = zsh2(svc, "tail -c 600 " + EXP_LOG + " 2>/dev/null");
            if (tail != null) {
                parseProg(tail);
                /* v8.9: exp.log 已经写着 "exploit completed" —— 不等 Shizuku 命令返回了。
                   之前卡顿的场次里那一轮 stdout 被残留子进程占着，永远等不到 EOF —— 一等就是几分钟不动。 */
                if (tail.contains("exploit completed")) {
                    say("[i] exp.log 已见 exploit completed —— 不再等 Shizuku 命令返回，继续往下走");
                    break;
                }
            }
        }
        if (s2rc[0] == -99) {
            String tail = zsh2(svc, "tail -c 600 " + EXP_LOG + " 2>/dev/null");
            String code = "E-S2-TIMEOUT", why = "exploit 超时（150s）";
            if (tail != null && (tail.contains("Oops") || tail.contains("panic"))) {
                code = "E-S2-PANIC"; why = "exploit 内核报错（panic/oops）—— 重启手机后再试";
            } else if (tail != null && tail.contains("leaf[")) {
                code = "E-S2-STUCK"; why = "exploit 卡死于 sidtab 遍历尾部 —— 已知问题，等脚本更新";
            }
            /* v8.8: 超时后状态未知 —— 不再往下碰 KSU 激活；v9.0: 走统一失败出口（自动重启） */
            fail(svc, 3, code, why, "exploit 超时（重启后再试）", true);
            return;
        } else if (s2rc[0] == -97) {
            fail(svc, 3, "E-S2-EX", "exploit 线程异常", "exploit 线程异常", true);
            return;
        }
        setProg(75, "exploit 结束，验证 root");
        /* v8.5: 保存 exploit 完整日志到 /sdcard/OneRoot/exp.log（v8.8: 路径修正为 /data/local/tmp/exp.log） */
        zsh2(svc, "mkdir -p " + LOG_DIR + "; cp " + EXP_LOG + " " + LOG_DIR + "/exp.log 2>/dev/null");

        /* v8.8: exploit 的 CFI 阶段失败（misc_fops 没写进去）→ 内核状态半坏，绝不继续 KSU 激活。
           注：v8.7 曾把 "hu deploy ok=0" 当失败 —— 那是误判（ok=0 是成功，hu 之后照样 uid=0），该检查已删除。
           v9.7: exploit 内部 CFI 失败会自己换 kernel page 重试（attempts=1 的 "cfi stage failed" 之后会有
                 "prepare_kernel_page retry" → 再来一次 "enter CFI stage" → "cfi write ret=35" → 成功）。
                 旧写法 grep -c 'cfi stage failed' 会两边都数到 → 把已经重试成功的场次误判成 E-S2-CFI（08:50 那场）。
                 改成只看「最后一次 CFI 事件」：grep -E 'cfi stage failed|cfi write ret=' | tail -1
                 是 cfi stage failed 才算真失败。 */
        String lastCfi = zsh2(svc, "grep -E 'cfi stage failed|cfi write ret=' " + EXP_LOG + " 2>/dev/null | tail -1");
        boolean cfiLastFail = lastCfi != null && lastCfi.contains("cfi stage failed");
        if (cfiLastFail) {
            fail(svc, 3, "E-S2-CFI", "exploit 的 CFI 阶段失败（cfi stage failed，misc_fops 没写进去）—— 不要继续，直接重启手机后再试。", "exploit CFI 失败：重启手机后再试", true);
            return;
        }
        if (lastCfi != null && lastCfi.contains("cfi write ret="))
            say("[i] CFI 阶段最终成功（日志里如有早期 cfi stage failed 是 exploit 自己重试前的）");

        /* v9.6: exploit completed 之后 hu relay 还要几秒才就绪（12-26 成功日志都是 5~7s 后才 hu -c id 成功；
           08:38 那场在 +0.7s 就查 → 空 → 误判 E-ROOT-VERIFY）→ 改成每 800ms 轮询，最多等 16s */
        boolean rooted = false;
        String idOut = null;
        for (int i = 0; i < 20; i++) {
            idOut = zsh2(svc, WD + "/hu -c id");
            if (idOut != null && idOut.contains("uid=0")) {
                rooted = true;
                if (i > 0) say("[i] hu relay 就绪（等了 " + (i * 800) + "ms）");
                break;
            }
            if (i == 0) say("[i] hu relay 还没就绪 —— 每 800ms 重试（exploit completed 后 relay 要几秒才挂上）…");
            Thread.sleep(800);
        }
        if (rooted) {
            say("[OK] root 通道 = hu relay（exploit 命中）");
            step(3, ST_DONE, "hu relay 拿到 uid=0");
        }
        if (!rooted) {
            fail(svc, 3, "E-ROOT-VERIFY", "shell 域未拿到 root —— 看上方 exploit 日志定位；冷却后重启再试（首发命中率最高）", "exploit 未拿到 root（重启后再试）", true);
            return;
        }
        syncDiag(svc);

        doKsuShizuku(svc);
    }

    /* v5.5: exploit 进度解析（exp.log 尾部关键词 → 百分比） */
    void parseProg(String tail) {
        if (tail.contains("worker enroll") || tail.contains("fk3: go uid=0"))
            setProg(88, "worker 提权");
        else if (tail.contains("rootsvc: stage enter")) setProg(68, "rootsvc 阶段");
        else if (tail.contains("sidtab discovered")) setProg(72, "sidtab 发现");
        else if (tail.contains("leaf[")) {
            int i = tail.lastIndexOf("leaf[") + 5;
            int n = 0;
            while (i < tail.length() && tail.charAt(i) >= '0' && tail.charAt(i) <= '9') {
                n = n * 10 + (tail.charAt(i) - '0');
                i++;
            }
            setProg(72 + Math.min(n, 52) * 15 / 52, "sidtab leaf " + n + "/52");
        }
        else if (tail.contains("enter CFI stage")) setProg(55, "CFI 阶段");
        else if (tail.contains("restore done")) setProg(62, "CFI 修复");
        else if (tail.contains("exploit chain complete")) setProg(50, "exploit 链完成");
        else if (tail.contains("install_embedded_exp64")) setProg(42, "内核写入");
        else if (tail.contains("slide-kaslr-ok")) setProg(35, "KASLR 泄露完成");
    }

    /* v9.11: diag.log 现在在 APP 内部目录；同步 /sdcard/OneRoot/diag.log 改走独立线程（fire-and-forget）。
       09:56 那场就是卡死在这里：getExternalFilesDir() 调 FUSE 不返回，worker 永远停在「验证 root」。
       （2026-12-27 修复：流程里不再同步调任何外部存储接口） */
    void syncDiag(IShizukuService svc) {
        try {
            if (svc == null) return;
            /* v9.11: 上一次还没推完就跳过 —— 防两个线程同时写同一个 /sdcard/OneRoot/diag.log */
            if (!diagSyncBusy.compareAndSet(false, true)) return;
            Thread t = new Thread(() -> {
                try {
                    File df = new File(filesDirPath(), "diag.log");
                    if (df.exists()) zdeploy(svc, df, LOG_DIR + "/diag.log");
                } catch (Throwable ignored) {
                } finally { diagSyncBusy.set(false); }
            }, "diag-sync");
            t.setDaemon(true);
            t.start();
        } catch (Throwable t2) { diagSyncBusy.set(false); }
    }

    /* v8.5: 用 root 域（su/hu）把 diag.log 同步到 /sdcard/OneRoot/diag.log */
    void syncDiagLocal() {
        try {
            String d = filesDirPath() + "/diag.log";
            String su = suBin();
            if (su != null) {
                sh2(10000, su, "-c", "mkdir -p " + LOG_DIR + "; cp '" + d + "' " + LOG_DIR + "/diag.log");
                return;
            }
            File hu = new File(pl, "hu");
            if (sh(10000, hu.getPath(), "-c", "true") == 0)
                sh2(10000, hu.getPath(), "-c", "mkdir -p " + LOG_DIR + "; cp '" + d + "' " + LOG_DIR + "/diag.log");
        } catch (Throwable ignored) {}
    }

    /* ==================== v6.0: KSU 激活（late-load kernelsu.ko + su/ksud 用户态） ==================== */

    /* 从 /proc/kallsyms 的 _text 实地址算 slide（需 hu root；KASLR 每 boot 变） */
    String ksuSlide(String out) {
        if (out == null) return null;
        for (String ln : out.split("\n")) {
            String t = ln.trim();
            if (t.endsWith(" _text") || t.endsWith("\t_text")) {
                int sp = t.indexOf(' ');
                if (sp <= 0) continue;
                try {
                    long a = Long.parseUnsignedLong(t.substring(0, sp), 16);
                    return Long.toHexString(a - 0xffffffc010000000L);
                } catch (Throwable ignored) {}
            }
        }
        return null;
    }

    String ksuParams(String mgrUid) {
        String u = tidy(mgrUid);
        if (u.length() == 0) u = "0";
        return "allow_shell=1 lio_fake_policy=1 lio_manager_uid=" + u
            + " ksu_bitmap_enabled=0 su_domain=auto su_path=/data/adb/su su_redirect_path=/data/adb/su sr_stat_redirect=1";
    }

    String ksuMgrUidFromTxt(String s) {
        if (s == null) return "";
        java.util.regex.Matcher mm = java.util.regex.Pattern.compile("userId=(\\d+)").matcher(s);
        return mm.find() ? mm.group(1) : "";
    }

    /* Shizuku 通道：exploit 已拿到 hu root 之后调用 */
    void doKsuShizuku(IShizukuService svc) throws Exception {
        String K = WD + "/ksu";
        String hu = WD + "/hu";
        say("========== KSU 激活（KernelSU 越狱模式） ==========");
        step(4, ST_RUNNING, "取 slide / 加载 kernelsu.ko ...");

        String mod = tidy(zsh2(svc, hu + " -c \"grep -c '^kernelsu ' /proc/modules\""));
        if (mod.startsWith("1")) {
            say("[i] kernelsu 模块已在运行 —— 跳过加载");
            step(4, ST_DONE, "已加载（跳过）");
        } else {
            setProg(80, "KSU 取 slide");
            String ks = zsh2(svc, hu + " -c \"echo 0 > /proc/sys/kernel/kptr_restrict; grep -w _text /proc/kallsyms | head -1; echo 2 > /proc/sys/kernel/kptr_restrict\"");
            String slide = ksuSlide(ks);
            if (slide == null) {
                fail(svc, 4, "E-KSU-SLIDE", "取不到 _text 地址（kallsyms 异常）", "取不到 _text 地址（kallsyms 异常）", true);
                return;
            }
            String mu = ksuMgrUidFromTxt(zsh2(svc, "dumpsys package " + KSU_MGR_PKG + " 2>/dev/null | grep -m1 userId="));
            if (mu.length() == 0)
                mu = tidy(zsh2(svc, hu + " -c \"stat -c %u /data/data/" + KSU_MGR_PKG + "\""));
            say("[i] slide=0x" + slide + " | 管理器 uid=" + mu);
            setProg(84, "加载 kernelsu.ko");
            cfiStageFailed = false; loaderModuleLoaded = false;   /* v8.2: 只认本次 loader 的输出 */
            String pload = hu + " -c \"cd " + K + " && ./load_ko_lio_tas " + K + "/kernelsu_tas_patched_v2.ko 0x" + slide + " '" + ksuParams(mu) + "'\"";
            int lrc = zsh(60000, svc, pload);
            if (cfiStageFailed) {
                /* v8.2: loader 内嵌 exp64 的 CFI 写入没生效（misc_fops mismatch）→ 即使 module loaded OK 也是半加载，
                   绝不能再往下跑 ksu_setup —— 否则坏状态上继续操作会引发内核崩溃重启 */
                if (loaderModuleLoaded) say("[!] 半加载状态（module loaded OK 但 CFI 失败）：不要操作手机，直接重启 → 重开 Shizuku → 再点一键提权");
                fail(svc, 4, "E-KSU-CFI", "loader CFI 写入未生效（cfi stage failed）—— 中止后续 ksu_setup / su 验证", "CFI 写入未生效 → 重启手机 → 重开 Shizuku → 重试", true);
                return;
            }
            String chk = tidy(zsh2(svc, hu + " -c \"grep -c '^kernelsu ' /proc/modules\""));
            /* v9.9: 09:29 场次 init_module 在内核里自旋（[load_ko_lio_tas] R 烧 100% CPU）→ hu/Shizuku 全断 →
               zsh2 直接 null。这里改用 app 域 sh2 再读一次 /proc/modules（app 能读，不依赖 Shizuku）。 */
            if (!chk.startsWith("1")) {
                String chk2 = tidy(sh2(4000, "sh", "-c", "grep -c '^kernelsu ' /proc/modules 2>/dev/null"));
                if (chk2.startsWith("1")) chk = chk2;
            }
            if (!chk.startsWith("1")) {
                /* v9.9: 以前只认 -99；-98（waitFor 异常 / 远端死亡没拿到返回码）会掉进 E-KSU-LOAD 把内核自旋误报成
                   「未加载成功」且不记挂死标记。现在 -99 和 -98 都按挂死走 E-KSU-TIMEOUT。 */
                if (lrc == -99 || lrc == -98) {
                    say("[i] loader 返回码 lrc=" + lrc + "（-99=60s 超时 / -98=没拿到返回码：waitFor 异常或通道已断）");
                    String lst = tidy(zsh2t(svc, "cat /data/local/tmp/loader_steps 2>/dev/null | tr '\\n' ' '", 4000));
                    say("[i] loader_steps=" + (lst.length() == 0 ? "（读不到）" : lst));
                    markLoadHung();
                    fail(svc, 4, "E-KSU-TIMEOUT", "加载 kernelsu.ko 挂死：init_module 没返回（内核里自旋，loader 停在 init_module 那行）—— 本次开机不要再点【一键提权】，请重启手机后再试。", "kernelsu 加载挂死（重启后再试）", true);
                } else {
                    fail(svc, 4, "E-KSU-LOAD", "kernelsu 未加载成功（看上方 loader 输出）", "kernelsu 未加载成功", true);
                }
                return;
            }
            clearLoadHung();
            say("[OK] kernelsu 模块已加载");
            step(4, ST_DONE, "kernelsu 已加载（late-load）");
        }

        setProg(90, "KSU 装 su/ksud");
        step(5, ST_RUNNING, "ksu_setup.sh 装 su / ksud ...");
        int rc = zsh(60000, svc, hu + " -c \"sh " + K + "/ksu_setup.sh " + K + "\"");
        say("[i] ksu_setup.sh rc=" + rc);

        /* v8.8: KSU 安装校验 —— su / ksud 在不在 + 可执行 */
        String inst = tidy(zsh2(svc, hu + " -c \"[ -x /data/adb/su ] && [ -x /data/adb/ksu/bin/ksud ] && echo INSTALL_OK || echo INSTALL_MISSING\""));
        if (!inst.contains("INSTALL_OK")) {
            fail(svc, 5, "E-KSU-INSTALL", "KSU 安装校验失败：/data/adb/su 或 /data/adb/ksu/bin/ksud 缺失/不可执行（" + (inst.length() == 0 ? "无输出" : inst) + "）", "KSU 安装校验失败（su/ksud 缺失）", false);
            return;
        }
        say("[i] 安装校验: /data/adb/su + ksud 可执行 √");
        setProg(96, "KSU 验证 su");
        String sid = tidy(zsh2(svc, hu + " -c \"/data/adb/su -c id\""));
        String ksc = tidy(zsh2(svc, hu + " -c \"/data/adb/ksu/bin/ksud --self-check 2>&1 | head -1\""));
        if (!ksc.contains("version=")) {
            fail(svc, 5, "E-KSU-INSTALL", "KSU 安装校验失败：ksud --self-check 没返回 version（" + (ksc.length() == 0 ? "无输出" : ksc) + "）", "ksud 自检失败", false);
            return;
        }
        boolean ok = sid.contains("uid=0");
        say((ok ? "[OK] " : "[E-KSU-VERIFY] ") + "su: " + (sid.length() == 0 ? "无输出" : sid));
        if (ksc.length() > 0) say("[i] ksud: " + ksc);
        if (ok) {
            /* v8.7: 收尾把 SELinux 从 permissive 恢复 Enforcing；若 su 验证失败自动回退 permissive */
            String enf = tidy(zsh2t(svc, hu + " -c \"echo 1 > /sys/fs/selinux/enforce 2>/dev/null; getenforce 2>/dev/null\"", 15000));
            if (enf.length() > 0) say("[i] SELinux 收尾: " + enf);
            if (enf.toLowerCase().contains("enforcing")) {
                String sid2 = tidy(zsh2t(svc, hu + " -c \"/data/adb/su -c id\"", 15000));
                if (!sid2.contains("uid=0")) {
                    zsh2t(svc, hu + " -c \"echo 0 > /sys/fs/selinux/enforce 2>/dev/null\"", 10000);
                    say("[!] Enforcing 后 su 验证未通过，已回退 permissive（不影响本次 root）");
                } else {
                    sid = sid2;
                }
            }
            step(5, ST_DONE, "su uid=0" + (ksc.length() > 0 ? " · " + ksc : ""));
            setProg(100, "KSU 提权完成");
            say("[OK] KSU 提权完成 —— 打开 KernelSU 管理器应显示 工作中[越狱模式]");
            openKsuManager();   /* v8.3: 成功 → 自动拉起 KernelSU 管理器 */
        } else {
            fail(svc, 5, "E-KSU-VERIFY", "/data/adb/su 未返回 uid=0 —— 向上翻日志", "/data/adb/su 未返回 uid=0", false);
        }
        syncDiag(svc);
    }

    /* v6.1: kernelsu 已加载时只做状态确认（用户态验证），不再重复加载/exploit */
    void ksuVerifyOnly(IShizukuService svc) throws Exception {
        say("========== KSU 状态确认（模块已在线，跳过加载） ==========");
        step(4, ST_DONE, "kernelsu 模块已加载（在线）");
        String sid = "", ksc = "";
        if (svc != null) {
            say("[i] 经 Shizuku shell 通道验证 ...");
            sid = tidy(zsh2(svc, "/data/adb/su -c id 2>&1"));
            ksc = tidy(zsh2(svc, "/data/adb/ksu/bin/ksud --self-check 2>&1 | head -1"));
        }
        /* v6.1: KSU su_redirect 下 app 域直接调 su 也可用（真机实测 uid=0） */
        if (!sid.contains("uid=0")) {
            String su = suBin();
            if (su != null) {
                String d = tidy(sh2(15000, su, "-c", "id 2>&1"));
                if (d.contains("uid=0")) {
                    sid = d;
                    say("[i] 经 app 域 su 通道验证（" + su + "）...");
                    ksc = tidy(sh2(15000, su, "-c", "/data/adb/ksu/bin/ksud --self-check 2>&1 | head -1"));
                }
            }
        }
        if (sid.length() == 0 && svc == null)
            say("[i] Shizuku 未授权/离线，且 app 域 su 不可用 —— 属正常，越狱模式已在内核生效");
        boolean ok = sid.contains("uid=0");
        if (sid.length() > 0 || ok)
            say((ok ? "[OK] " : "[!] ") + "KSU su(/data/adb/su): " + (sid.length() == 0 ? "无输出" : sid.replace("\n", " ")));
        if (ksc.length() > 0) say("[i] ksud: " + ksc);
        if (ok) {
            say("[OK] KSU 越狱模式在线（无需重新提权）—— KernelSU 管理器应显示 工作中[越狱模式]");
            step(5, ST_DONE, "su uid=0");
        } else {
            say("[i] 请打开 KernelSU 管理器确认显示 工作中[越狱模式]；或授权 Shizuku 后再点【一键检测】");
            step(5, ST_SKIP, "未验证（Shizuku 未授权 / su 不可用）");
        }
        setProg(100, "KSU 已在线");
    }

    /* ==================== 主流程 ==================== */

    /* v8.0: 一键提权入口 —— 结束后（成功/失败）自动把本次日志另存一份 */
    void doRoot() throws Exception {
        if (!lyjGuard()) return;   /* lyj */
        runResult = 0;
        statAttempted = false;
        setSteps(ROOT_STEPS, ROOT_STEP_TIME);
        boolean threw = false;
        try {
            doRootInner();
        } catch (Throwable t) {
            threw = true;
            throw t;
        } finally {
            if (runResult == 0 && threw) runResult = 2;
            if (runResult != 0) {
                /* v9.16: 战绩记账 —— 只有过了门禁真的开打（doRootShizuku）的才算；KSU 已在线跳过 / 门禁拦下 不算 */
                if (statAttempted) {
                    int pi = (planChoice == 2) ? 2 : 1;
                    if (runResult == 1) planOk[pi]++; else planFail[pi]++;
                    savePlanStats();
                    say("[统计] " + planName() + (runResult == 1 ? " 成功" : " 失败") + " → " + planStatsLine());
                    h.post(() -> refreshPlanStatsUi());
                }
                autoSaveRunLog(runResult == 1);
                refreshStat();
            }
        }
    }

/* v9.0: 主流程 = 状态快照 → 干净开局门禁 → Shizuku shell 单通道。
       只走 Shizuku（同 adb shell 的 shell 域）；app 域 exploit 兜底 / app 域 hu 通道已删。
       同一次开机只允许跑一发：试过 / 有残留 → 自动重启换开机。 */
    void doRootInner() throws Exception {
        say("===== 一键提权开始 " + FULL_FMT.format(new java.util.Date()) + " | 开机 " + uptimeSec() + "s =====");
        say("[i] 方案 = KSU（越狱模式）· 单通道 = Shizuku shell 域"); say("[i] 提权方案 = " + planName());
        say("[i] Shizuku 检测: " + shizukuState()); /* v6.1: Shizuku 权限检测 */

        /* v8.1: 设备/系统白名单校验 —— 只认 LIO-AN00 + HarmonyOS 4.2.0.136，不是就拒绝执行 */
        step(0, ST_RUNNING, "校验机型 / 系统 / 内核 ...");
        detectDevice();
        renderDevice();
        say("[i] 设备: " + devModel + " | " + devDisplay + " | Android " + devRelease
            + " (API " + devSdk + ") | 内核 " + (devKernel.length() > 0 ? devKernel : "未知"));
        if (!devOk) {
            fail(null, 0, "E-DEVICE", "设备不适配，拒绝执行：" + devWhy, devWhy, false);
            return;
        }
        step(0, ST_DONE, devModel + " / " + sysVer());

        step(1, ST_RUNNING, "解压 / 同步 payload ...");
        ensurePayload();
        step(1, ST_DONE, "cve.so " + CVE_SIZE + "B · payload " + PAYLOAD_VER);

        /* ---------- v9.0: 状态快照 ---------- */
        IShizukuService svc = zsvcQuiet();
        String bid = bootId();
        long up = uptimeSec();
        boolean ksuLoaded = tidy(sh2(10000, "sh", "-c", "grep -c '^kernelsu ' /proc/modules 2>/dev/null")).startsWith("1");
        File hu = new File(pl, "hu");
        boolean huAlive = sh(15000, hu.getPath(), "-c", "id") == 0;
        String su = suBin();
        boolean suAlive = su != null && sh(15000, su, "-c", "id") == 0;
        boolean tried = triedThisBoot();
        String ash = svc != null ? tidy(zsh2(svc, "ls /dev 2>/dev/null | grep -c '^ashmem'")) : "?";
        say("[snap] boot=" + bid + " | bt=" + bootKey() + " | 开机=" + up + "s | Shizuku=" + (svc != null ? "在线" : "离线")
            + " | ksu=" + ksuLoaded + " | hu=" + huAlive + " | su=" + suAlive
            + " | 本次开机已试过=" + tried + " | loadHung=" + loadHungThisBoot() + " | /dev/ashmem 节点=" + ash);

        /* v9.1: 病态日志 —— 环境和它自己的东西全写日志 */
        logEnvSnapshot(svc);

        /* 已经成功在线（ksu 模块在 + su 返回 uid=0）→ 只做验证，不再折腾 */
        String suIdSh = svc != null ? zsh2(svc, "/data/adb/su -c id 2>&1") : null;
        boolean suNow = suAlive || (suIdSh != null && suIdSh.contains("uid=0"));
        if (ksuLoaded && suNow) {
            step(2, ST_SKIP, "KernelSU 已在线，无需部署");
            step(3, ST_SKIP, "KernelSU 已在线，无需 exploit");
            ksuVerifyOnly(svc);
            if (svc != null) syncDiag(svc); else syncDiagLocal();
            return;
        }
        if (ksuLoaded) {
            /* 模块在但 su 还没配好 = 半截状态 */
            if (svc == null) {
                say("[i] kernelsu 模块已加载，但 Shizuku 离线、su 也验证不了 —— 打开 KernelSU 管理器确认；要重新验证请激活 Shizuku 再点");
                step(2, ST_SKIP, "KernelSU 已在线（无法验证）");
                step(3, ST_SKIP, "KernelSU 已在线（无法验证）");
                setProg(100, "KSU 已在线（未验证）");
                return;
            }
            fail(svc, 0, "E-NOT-CLEAN", "kernelsu 模块在、但 su 还不可用（半截状态）—— 换一次干净开机", "KSU 半截状态：重启手机后再来", true);
            return;
        }

        /* 不干净：同一次开机已经试过 / hu 残留 / 上次 load ko 挂死过 → 自动重启换干净开机
           v9.10: loadHungThisBoot() 也加进门禁（以前只是展示）。09:47 那发就是：boot_id 被 exploit 改了 →
           triedThisBoot() 变 false、hu 也死了 → 门禁看不出来 → 在 init_module 刚自旋过的脏开机里又跑了一把
           exploit → rootsvc 阶段黑屏重启。 */
        if (tried || huAlive || loadHungThisBoot()) {
            fail(svc, 0, "E-NOT-CLEAN", "本次开机已经跑过或有残留（已试过=" + tried + " hu=" + huAlive
                + " loadHung=" + loadHungThisBoot() + "）—— 换一次干净开机", "本次开机已试过/有残留：重启手机后再来", true);
            return;
        }

        /* Shizuku 门禁：唯一通道 */
        if (svc == null) {
            try {
                if (Shizuku.pingBinder()) {
                    say("[3/4] Shizuku 在线但未授权 —— 弹窗请求授权 ...");
                    step(2, ST_RUNNING, "等待 Shizuku 授权（授权后自动继续）...");
                    Shizuku.requestPermission(10001);
                    say("[i] 请在弹窗点【允许】，授权后自动继续");
                    return;
                }
            } catch (Throwable t) { say("[i] Shizuku 不可用: " + t.getMessage()); }
            fail(null, 2, "E-SHIZUKU", "Shizuku 不在线 —— 只走 Shizuku shell 通道（同 adb shell 的 shell 域），请先激活 Shizuku 再点【一键提权】", "Shizuku 未激活：请先激活 Shizuku", false);
            return;
        }

        /* 开机冷却：距开机不到 40s → 等满再开打（首发命中率最高）
           v9.6: 冷却阈值 60s → 40s */
        if (up < 40) {
            say("[i] 开机才 " + up + "s —— 等满 40s 再开始 ...");
            step(2, ST_RUNNING, "等待开机满 40 秒（冷却）...");
            while (uptimeSec() < 40) {
                setProg(8, "冷却中：开机 " + uptimeSec() + "s / 40s");
                Thread.sleep(1000);
            }
        }

        /* 标记：本次开机已开打（同一次开机再来 → E-NOT-CLEAN 自动重启） */
        markTriedThisBoot();
        statAttempted = true;   /* v9.16: 真的开打了 → 记战绩 */

        say("[3/4] 走 Shizuku 通道（shell 域 exploit）...");
        doRootShizuku(svc);
    }

    /* ==================== v8.4: 一键重启 ==================== */

    /* 【重启】按钮 → 确认框 → 独立线程 doReboot（不走 busy 闸：卡住时也要能按） */
    void confirmReboot() {
        try {
            /* v9.14: 系统 AlertDialog 在这台机上按钮点不动 → 同换成界面内覆盖层 */
            showOverlay("重启手机？", "立即重启。重启后 KSU 会掉，需要重新激活 Shizuku。",
                "取消", null,
                "重启", () -> new Thread(() -> {
                    try { doReboot(); } catch (Throwable t) { say("[E-REBOOT] " + t); }
                }, "reboot").start());
        } catch (Throwable t) {
            say("[E-REBOOT] 弹确认框失败: " + t);
        }
    }

    /* v8.10: 致命失败后提示重启 —— v9.2: 弹窗倒计时自动重启（5s）；v9.6: 5s → 10s
       v9.12: 不再自动重启 —— 失败只弹悬浮框，由用户确认：
              「需要重启手机」【重启】/【取消】 → 点【重启】再弹「确认重启」【确认重启】/【取消】
              → 点【确认重启】后 5 秒倒计时 → 执行 doReboot
       v9.14: 不用系统 AlertDialog 了 —— 本机 HarmonyOS 4.2 上系统 dialog 的按钮点不动
              （v9.12 小窗：任意点=onCancel；v9.13 全屏：点了没反应，10:47~10:57 实测）。
              改成主界面内的覆盖层（普通 View，和「一键提权」按钮同一套触摸，实测能点）。 */
    android.view.View overlayView = null;
    Runnable overlayCancel = null;

    void dismissOverlay() {
        try {
            if (overlayView != null) {
                android.view.ViewParent p = overlayView.getParent();
                if (p instanceof android.view.ViewGroup) ((android.view.ViewGroup) p).removeView(overlayView);
            }
        } catch (Throwable ignored) {}
        overlayView = null;
        overlayCancel = null;
    }

    /* v9.14: 界面内覆盖层弹框（标题 + 正文 + 下方两个文字按钮） */
    void showOverlay(final String title, final String msg, final String negText, final Runnable onNeg,
                     final String posText, final Runnable onPos) {
        try {
            dismissOverlay();
            android.widget.FrameLayout fl = new android.widget.FrameLayout(this);
            fl.setBackgroundColor(0xB4000000);
            fl.setClickable(true); /* 吃掉空白处点击，防穿透 */
            android.widget.LinearLayout card = new android.widget.LinearLayout(this);
            card.setOrientation(android.widget.LinearLayout.VERTICAL);
            android.graphics.drawable.GradientDrawable gd = new android.graphics.drawable.GradientDrawable();
            gd.setColor(0xFFFFFFFF);
            gd.setCornerRadius(dp(16));
            card.setBackground(gd);
            card.setPadding(dp(20), dp(20), dp(20), dp(14));

            android.widget.TextView tvT = new android.widget.TextView(this);
            tvT.setText(title); tvT.setTextSize(19f); tvT.setTextColor(0xFF000000);
            tvT.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            card.addView(tvT);

            android.widget.TextView tvM = new android.widget.TextView(this);
            tvM.setText(msg); tvM.setTextSize(15f); tvM.setTextColor(0xFF333333);
            tvM.setPadding(0, dp(10), 0, dp(12));
            card.addView(tvM);

            android.widget.LinearLayout row = new android.widget.LinearLayout(this);
            row.setOrientation(android.widget.LinearLayout.HORIZONTAL);
            row.setGravity(android.view.Gravity.END);

            android.widget.TextView btnNeg = new android.widget.TextView(this);
            btnNeg.setText(negText); btnNeg.setTextSize(16f); btnNeg.setTextColor(0xFF3482FF);
            btnNeg.setPadding(dp(14), dp(10), dp(14), dp(10));
            btnNeg.setClickable(true);
            btnNeg.setOnClickListener(v -> { try { dismissOverlay(); if (onNeg != null) onNeg.run(); } catch (Throwable ignored) {} });
            row.addView(btnNeg);

            android.widget.TextView btnPos = new android.widget.TextView(this);
            btnPos.setText(posText); btnPos.setTextSize(16f); btnPos.setTextColor(0xFF3482FF);
            btnPos.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            btnPos.setPadding(dp(14), dp(10), dp(14), dp(10));
            btnPos.setClickable(true);
            btnPos.setOnClickListener(v -> { try { dismissOverlay(); if (onPos != null) onPos.run(); } catch (Throwable ignored) {} });
            row.addView(btnPos);
            card.addView(row);

            android.widget.FrameLayout.LayoutParams lp = new android.widget.FrameLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT, android.widget.LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.gravity = android.view.Gravity.CENTER;
            lp.setMargins(dp(24), 0, dp(24), 0);
            fl.addView(card, lp);

            android.view.ViewGroup content = (android.view.ViewGroup) findViewById(android.R.id.content);
            content.addView(fl, new android.widget.FrameLayout.LayoutParams(
                android.widget.FrameLayout.LayoutParams.MATCH_PARENT, android.widget.FrameLayout.LayoutParams.MATCH_PARENT));
            overlayView = fl;
            overlayCancel = onNeg;
            say("[i] 覆盖层已显示：" + title);
        } catch (Throwable t) {
            say("[!] 显示覆盖层失败: " + t);
        }
    }

    /* v9.15: 提权方案选择 —— 点【一键提权】先弹覆盖层：方案一（自研 repro cve.so）/ 方案二（华子同款 cve2.so） */
    int planChoice = 1;
    boolean statAttempted = false;   /* v9.16: 本次真的开打了（过了门禁、要跑 exploit）才记战绩 */
    int[] planOk = new int[3];       /* 下标 1/2 = 方案一/方案二 */
    int[] planFail = new int[3];
    TextView tvStats;

    String planName() {
        return planChoice == 2 ? "方案二" : "方案一";
    }

    /* v9.16: 方案战绩持久化（files/plan_stats.txt，行格式: "1 ok 3" / "1 fail 1"） */
    void loadPlanStats() {
        try {
            File f = new File(filesDirPath(), "plan_stats.txt");
            if (!f.exists()) return;
            for (String ln : readTxt(f).split("\n")) {
                String[] p = ln.trim().split(" ");
                if (p.length < 3) continue;
                int idx = p[0].equals("2") ? 2 : (p[0].equals("1") ? 1 : 0);
                if (idx == 0) continue;
                try {
                    if (p[1].equals("ok")) planOk[idx] = Integer.parseInt(p[2]);
                    else if (p[1].equals("fail")) planFail[idx] = Integer.parseInt(p[2]);
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
    }

    void savePlanStats() {
        try {
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i <= 2; i++) {
                sb.append(i).append(" ok ").append(planOk[i]).append("\n");
                sb.append(i).append(" fail ").append(planFail[i]).append("\n");
            }
            writeTxt(new File(filesDirPath(), "plan_stats.txt"), sb.toString());
        } catch (Throwable ignored) {}
    }

    String planStatsLine() {
        return "方案一 " + planOk[1] + "胜" + planFail[1] + "负 · 方案二 " + planOk[2] + "胜" + planFail[2] + "负";
    }

    void refreshPlanStatsUi() {
        if (tvStats != null) tvStats.setText("方案战绩：" + planStatsLine());
    }

    void askPlan() {
        if (busy.get()) { say("[!] 有任务在跑，等它结束"); return; }
        try {
            dismissOverlay();
            android.widget.FrameLayout fl = new android.widget.FrameLayout(this);
            fl.setBackgroundColor(0xB4000000);
            fl.setClickable(true);
            android.widget.LinearLayout card = new android.widget.LinearLayout(this);
            card.setOrientation(android.widget.LinearLayout.VERTICAL);
            android.graphics.drawable.GradientDrawable gd = new android.graphics.drawable.GradientDrawable();
            gd.setColor(0xFFFFFFFF);
            gd.setCornerRadius(dp(16));
            card.setBackground(gd);
            card.setPadding(dp(20), dp(20), dp(20), dp(14));

            android.widget.TextView tvT = new android.widget.TextView(this);
            tvT.setText("选择提权方案");
            tvT.setTextSize(19f); tvT.setTextColor(0xFF000000);
            tvT.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            card.addView(tvT);

            android.widget.TextView tvM = new android.widget.TextView(this);
            tvM.setText("方案一：自研 repro 版 cve.so（2345984B）\n方案二：华子提权同款 cve.so（2427224B）\n\n选一个开始提权：");
            tvM.setTextSize(15f); tvM.setTextColor(0xFF333333);
            tvM.setPadding(0, dp(10), 0, dp(8));
            card.addView(tvM);

            android.widget.TextView op1 = new android.widget.TextView(this);
            op1.setText("方案一");
            op1.setTextSize(17f); op1.setTextColor(0xFF3482FF);
            op1.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            op1.setPadding(dp(4), dp(12), dp(4), dp(12));
            op1.setClickable(true);
            op1.setOnClickListener(v -> {
                dismissOverlay();
                planChoice = 1;
                say("[i] 已选 " + planName());
                runBg(this::doRoot);
            });
            card.addView(op1);

            android.widget.TextView op2 = new android.widget.TextView(this);
            op2.setText("方案二");
            op2.setTextSize(17f); op2.setTextColor(0xFF3482FF);
            op2.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            op2.setPadding(dp(4), dp(12), dp(4), dp(12));
            op2.setClickable(true);
            op2.setOnClickListener(v -> {
                dismissOverlay();
                planChoice = 2;
                say("[i] 已选 " + planName());
                runBg(this::doRoot);
            });
            card.addView(op2);

            android.widget.TextView canc = new android.widget.TextView(this);
            canc.setText("取消");
            canc.setTextSize(16f); canc.setTextColor(0xFF888888);
            canc.setPadding(dp(4), dp(12), dp(4), dp(6));
            canc.setGravity(android.view.Gravity.END);
            canc.setClickable(true);
            canc.setOnClickListener(v -> dismissOverlay());
            card.addView(canc);

            android.widget.FrameLayout.LayoutParams lp = new android.widget.FrameLayout.LayoutParams(
                android.widget.LinearLayout.LayoutParams.MATCH_PARENT, android.widget.LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.gravity = android.view.Gravity.CENTER;
            lp.setMargins(dp(24), 0, dp(24), 0);
            fl.addView(card, lp);

            android.view.ViewGroup content = (android.view.ViewGroup) findViewById(android.R.id.content);
            content.addView(fl, new android.widget.FrameLayout.LayoutParams(
                android.widget.FrameLayout.LayoutParams.MATCH_PARENT, android.widget.FrameLayout.LayoutParams.MATCH_PARENT));
            overlayView = fl;
            overlayCancel = null;
            say("[i] 覆盖层已显示：选择提权方案");
        } catch (Throwable t) {
            say("[!] 显示方案选择失败: " + t);
        }
    }

    void autoRebootAfterFail(final String why) {
        if (rebootPromptOn) { say("[i] 重启悬浮框已在（不重复弹）：" + why); return; }
        rebootPromptOn = true;
        say("[i] " + why + " → 弹悬浮框，等用户确认是否重启（不自动重启）");
        h.post(() -> showOverlay("需要重启手机",
            why + "\n\n提权失败，建议重启手机换一次干净开机。\n是否重启？",
            "取消",
            () -> { rebootPromptOn = false; say("[i] 已取消（不重启）—— 需要时点【重启】或长按电源键"); },
            "重启",
            () -> askConfirmReboot(why)));
    }

    /* v9.12: 第二次确认 ——【确认重启】/【取消】；确认后 5 秒倒计时再重启 */
    void askConfirmReboot(final String why) {
        try {
            showOverlay("确认重启",
                "确认重启手机吗？\n\n点【确认重启】后 5 秒倒计时，到时自动重启。\n开机后重新激活 Shizuku，再点【一键提权】。",
                "取消",
                () -> { rebootPromptOn = false; say("[i] 已取消重启 —— 需要时点【重启】或长按电源键"); },
                "确认重启",
                () -> { say("[i] 已确认重启 —— 5 秒倒计时后执行"); fireRebootDelayed(5); });
        } catch (Throwable t) {
            rebootPromptOn = false;
            say("[!] 弹确认框失败（不自动重启）: " + t);
        }
    }

    /* v9.12: 确认后的 5 秒倒计时 → doReboot（每秒报一次，日志可查） */
    void fireRebootDelayed(final int sec) {
        if (sec <= 0) {
            new Thread(() -> {
                try { doReboot(); }
                catch (Throwable t) { say("[E-REBOOT] 重启失败: " + t); }
                finally { rebootPromptOn = false; }
            }, "reboot").start();
            return;
        }
        say("[i] " + sec + " 秒后重启 ...");
        h.postDelayed(() -> fireRebootDelayed(sec - 1), 1000);
    }

    @Override public void onBackPressed() {
        if (overlayView != null) {
            Runnable c = overlayCancel;
            dismissOverlay();
            if (c != null) { try { c.run(); } catch (Throwable ignored) {} }
            return;
        }
        super.onBackPressed();
    }
/* v9.0: 统一失败出口 —— 所有失败都走这里：
       打错误码 → 步骤标红 → 进度 0% → 存日志 → reboot=true 的按失败表自动重启。
       随机类（CFI 失败 / 超时 / 没拿到 root / 加载失败）→ reboot=true；
       代码类（部署校验、安装校验、Shizuku 没开）→ reboot=false。 */
    void fail(IShizukuService svc, int stepIdx, String code, String msg, String uiMsg, boolean reboot) {
        say("[" + code + "] " + msg);
        String ui = (uiMsg == null || uiMsg.length() == 0) ? code : uiMsg;
        if (stepIdx >= 0) step(stepIdx, ST_FAIL, ui);
        setProg(0, "失败：" + ui);
        if (svc != null) syncDiag(svc); else syncDiagLocal();
        if (reboot) autoRebootAfterFail(code + " · " + ui);
    }

    /* 一键重启（v8.8）：① Shizuku shell（同 adb shell 的 shell 域，直接 reboot） → ② su
       注意：v8.7 及以前先走 hu relay 的 `hu -c reboot` —— 实测会把系统冻住卡死，已彻底不用 hu 重启。 */
    void doReboot() throws Exception {
        say("===== 一键重启 =====");
        boolean sent = false;

        /* ① Shizuku shell（同 adb shell 的 shell 域） */
        try {
            IShizukuService svc = zsvcQuiet();
            if (svc != null) {
                say("[i] 通道 = Shizuku shell → reboot");
                svc.newProcess(new String[]{"/system/bin/sh", "-c",
                    "reboot; svc power reboot; setprop sys.powerctl reboot"}, null, "/");
                sent = true;
            }
        } catch (Throwable t) { say("[!] Shizuku 通道重启失败: " + t); }

        /* ② su */
        if (!sent) {
            String su = suBin();
            if (su != null) {
                say("[i] 通道 = su → reboot");
                try { sh(5000, su, "-c", "reboot"); } catch (Throwable ignored) {}
                sent = true;
            }
        }

        if (!sent) {
            say("[E-REBOOT] 没有可用通道（Shizuku 未激活/未授权，也没 root）—— 只能长按电源键或电脑 adb reboot");
            return;
        }
        Thread.sleep(4000);
        say("[!] 4 秒了还没重启 —— 可能被系统拒绝；先激活 Shizuku 再点【重启】，或长按电源键");
    }

    /* ==================== v5.7: 一键环境检测（root 权限 / 框架 / 环境） ==================== */
    String tidy(String s) { return s == null ? "" : s.trim(); }

    void doCheck() throws Exception {
        say("========== 一键检测开始 " + FULL_FMT.format(new java.util.Date()) + " | 开机 " + uptimeSec() + "s ==========");
        setSteps(CHECK_STEPS, CHECK_STEP_TIME);
        step(0, ST_RUNNING, "读取设备信息 ...");
        ensurePayload();
        setProg(10, "设备信息");

        /* ---- 0. 设备 ---- */
        say("[0/4] 设备: " + tidy(sh2(6000, "getprop", "ro.product.model"))
            + " | " + tidy(sh2(6000, "getprop", "ro.build.display.id"))
            + " | Android " + tidy(sh2(6000, "getprop", "ro.build.version.release"))
            + " (SDK " + tidy(sh2(6000, "getprop", "ro.build.version.sdk")) + ")"
            + " | 开机 " + uptimeSec() + "s");
        detectDevice();
        renderDevice();
        say("  适配校验: " + (devOk ? "[OK] 已适配（" + EXPECT_MODEL + " / 4.2.0.136）" : "[!] 不适配: " + devWhy));
        step(0, ST_DONE, devModel + " / " + sysVer());

        /* ---- 1. Root 权限 ---- */
        setProg(30, "Root 检测");
        step(1, ST_RUNNING, "su / hu / KernelSU 检测 ...");
        say("[1/4] Root 权限检测 ...");
        String su = suBin();
        boolean suOk = false;
        if (su != null) {
            String id = sh2(15000, su, "-c", "id");
            suOk = id != null && id.contains("uid=0");
            say("  " + (suOk ? "[OK]" : "[--]") + " su(" + su + "): " + (id == null ? "无输出" : id.trim()));
        } else {
            say("  [--] su 不存在（/system/bin/su 等路径都没有）");
        }

        String huId = tidy(sh2(15000, new File(pl, "hu").getPath(), "-c", "id"));
        say("  " + (huId.contains("uid=0") ? "[OK]" : "[--]") + " hu relay 通道: " + (huId.length() > 0 ? huId : "不可用"));
        String ksuMod = tidy(sh2(10000, "sh", "-c", "grep -c '^kernelsu ' /proc/modules 2>/dev/null"));
        boolean ksuOn = ksuMod.startsWith("1");
        say("  " + (ksuOn ? "[OK]" : "[--]") + " KernelSU 模块: " + (ksuOn ? "kernelsu Live" : "未加载"));
        boolean ksuSuOk = false;
        if (ksuOn) {
            /* v6.1: KSU su 验证优先级: Shizuku(shell 2000) → app 域 su（KSU su_redirect 实测可用） */
            String ksuId = "", ksc = "";
            IShizukuService ksvc = zsvc();
            if (ksvc != null) {
                ksuId = tidy(zsh2(ksvc, "/data/adb/su -c id 2>&1"));
                ksc = tidy(zsh2(ksvc, "/data/adb/ksu/bin/ksud --self-check 2>&1 | head -1"));
            }
            if (!ksuId.contains("uid=0") && su != null) {
                String d = tidy(sh2(15000, su, "-c", "id 2>&1"));
                if (d.contains("uid=0")) ksuId = d;
                ksc = tidy(sh2(15000, su, "-c", "/data/adb/ksu/bin/ksud --self-check 2>&1 | head -1"));
            }
            ksuSuOk = ksuId.contains("uid=0");
            say("  " + (ksuSuOk ? "[OK]" : "[--]") + " KSU su(/data/adb/su): "
                + (ksuId.length() > 0 ? ksuId.replace("\n", " ") : "无输出（Shizuku 授权后自动走 shell 通道验证）"));
            if (ksc.length() > 0) say("  [i] ksud: " + ksc);
        }
        step(1, ST_DONE, ksuSuOk ? "KSU su 可用" : (suOk ? "su 可用" : (huId.contains("uid=0") ? "hu relay 可用" : "无 root")));

        /* ---- 2. 框架 / 模块 ---- */
        setProg(55, "框架/模块检测");
        step(2, ST_RUNNING, "模块 / LSPosed / Zygisk 检测 ...");
        say("[2/4] 框架 / 模块检测 ...");
        String modOut = su != null ? sh2(15000, su, "-c", "ls /data/adb/modules 2>/dev/null") : null;
        if (modOut != null && modOut.trim().length() > 0) {
            String[] arr = modOut.trim().split("\n");
            StringBuilder sb = new StringBuilder();
            for (String m : arr) sb.append(m.trim()).append(" ");
            say("  [OK] 模块(/data/adb/modules) " + arr.length + " 个: " + sb.toString().trim());
            String dis = su != null ? sh2(15000, su, "-c", "ls /data/adb/modules/*/disable 2>/dev/null") : null;
            if (dis != null && dis.trim().length() > 0) say("  [i] 已禁用标记: " + dis.trim().replace("\n", " "));
        } else {
            say("  [--] 模块(/data/adb/modules): 无（或未提权读不到）");
        }
        String lspMod = (modOut != null && modOut.contains("zygisk_lsposed")) ? "有" : "无";
        String znext = (modOut != null && modOut.contains("zygisksu")) ? "有" : "无";
        say("  [i] 框架模块: LSPosed(zygisk_lsposed)=" + lspMod + " | Zygisk Next(zygisksu)=" + znext);
        String pkg = tidy(sh2(10000, "sh", "-c", "pm list packages 2>/dev/null | grep -i -E 'lsposed|xposed' | head -5"));
        say("  " + (pkg.length() > 0 ? "[OK]" : "[--]") + " Xposed/LSPosed 管理端: " + (pkg.length() > 0 ? pkg.replace("\n", " ") : "未装"));
        step(2, ST_DONE, (modOut != null && modOut.trim().length() > 0 ? "模块 " + modOut.trim().split("\n").length + " 个" : "无模块")
            + " · LSPosed " + lspMod + " / Zygisk " + znext);

        /* ---- 3. 环境 ---- */
        setProg(75, "环境检测");
        step(3, ST_RUNNING, "Shizuku / SELinux / 网络 ...");
        say("[3/4] 环境检测 ...");
        boolean szOn = false;
        int szPerm = -2;
        try { szOn = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        if (szOn) { try { szPerm = Shizuku.checkSelfPermission(); } catch (Throwable ignored) {} }
        String szp = tidy(sh2(8000, "sh", "-c", "ps -A -o PID,USER,PPID,NAME 2>/dev/null | grep shizuku_server | head -1"));
        say("  Shizuku: " + (szOn ? "在线" : "离线")
            + " | 权限: " + (szOn ? (szPerm == 0 ? "已授权" : (szPerm == -1 ? "未授权" : "未知(" + szPerm + ")")) : "-")
            + (szp.length() > 0 ? " (" + szp + ")" : ""));
        IShizukuService szSvc = null;
        if (szOn && szPerm == 0) {
            szSvc = zsvc();
            if (szSvc != null) {
                String sid = tidy(zsh2(szSvc, "id 2>&1"));
                say("  " + (sid.contains("uid=2000") ? "[OK]" : "[!]") + " Shizuku shell 通道: " + (sid.length() > 0 ? sid.replace("\n", " ") : "无输出"));
            }
        } else if (szOn) {
            say("  [i] Shizuku 在线但未授权本应用 —— 点【一键提权】会自动弹窗请求授权");
        }
        String se = tidy(sh2(6000, "getenforce"));
        if ((se.contains("Permission") || se.contains("denied") || se.length() == 0) && szSvc != null)
            se = tidy(zsh2(szSvc, "getenforce 2>&1"));
        if (se.contains("Permission") || se.contains("denied") || se.length() == 0) se = "读不到（app 域受限）";
        say("  SELinux: " + se);
        String tport = tidy(sh2(6000, "getprop", "service.adb.tcp.port"));
        String tlisten = tidy(sh2(6000, "sh", "-c", "netstat -ltn 2>/dev/null | grep ':5555' | head -1"));
        say("  TCP ADB: port属性=" + (tport.length() > 0 ? tport : "(空)") + (tlisten.length() > 0 ? " | 5555 监听中" : " | 5555 未监听"));
        say("  payload " + WD + ": " + tidy(sh2(6000, "sh", "-c", "ls " + WD + " 2>/dev/null | wc -l")) + " 个文件");
        String ip = tidy(sh2(6000, "sh", "-c", "ip -4 addr show wlan0 2>/dev/null | grep -o 'inet [0-9.]*' | head -1"));
        say("  WiFi IP: " + (ip.length() > 0 ? ip.replace("inet ", "") : "未取到"));
        step(3, ST_DONE, "Shizuku " + (szOn ? (szPerm == 0 ? "已授权" : "未授权") : "离线") + " · SELinux " + se);

        /* ---- 4. 结论 ---- */
        setProg(95, "汇总");
        step(4, ST_RUNNING, "汇总 ...");
        say("[4/4] 结论: root=" + (ksuSuOk ? "可用(KSU 越狱模式)" : (suOk ? "su 可用(KSU su)" : "不可用"))
            + " | 模块=" + (modOut != null && modOut.trim().length() > 0 ? "有" : "无")
            + " | KSU=" + (ksuOn ? (ksuSuOk ? "已激活" : "已加载(su 未验证)") : "未加载")
            + " | Shizuku=" + (szOn ? ("在线/" + (szPerm == 0 ? "已授权" : "未授权")) : "离线"));
        step(4, ST_DONE, (ksuSuOk ? "root 可用（KSU）" : (suOk ? "su 可用" : "root 不可用"))
            + " · Shizuku " + (szOn ? (szPerm == 0 ? "已授权" : "未授权") : "离线"));
        setProg(100, "检测完成");
        say("========== 一键检测结束 ==========");
        syncDiagLocal();
    }
}
