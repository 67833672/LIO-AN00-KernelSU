#!/system/bin/sh
# KernelSU 用户态安装 (LIO-AN00 / TAS kernelsu.ko) — 由一键Root APP 以 root 身份调用
# 用法: sh ksu_setup.sh <PKG>   (PKG 下需有 bin/{su_fdchan,ksud,ksud.real,busybox})
set -u
PKG=${1:-$(dirname "$0")}
ADB=/data/adb
KBIN=$ADB/ksu/bin
BIN=$PKG/bin

[ "$(id -u)" = "0" ] || { echo "KSU_SETUP_FAIL: not root"; exit 1; }
for f in su_fdchan ksud ksud.real busybox; do
  [ -f "$BIN/$f" ] || { echo "KSU_SETUP_FAIL: missing $BIN/$f"; exit 1; }
done

mkdir -p "$ADB" "$ADB/ksu" "$KBIN" 2>/dev/null || { echo "KSU_SETUP_FAIL: mkdir"; exit 1; }
chmod 0711 "$ADB" 2>/dev/null

put() {
  cat "$1" > "$2" || { echo "KSU_SETUP_FAIL: copy $2"; exit 1; }
  chown 0:0 "$2" 2>/dev/null
  chmod "$3" "$2" 2>/dev/null
  chcon "$4" "$2" 2>/dev/null
}

put "$BIN/su_fdchan" "$ADB/su" 0755 u:object_r:system_file:s0
put "$BIN/su_fdchan" "$KBIN/su_fdchan" 0755 u:object_r:system_file:s0
put "$BIN/ksud" "$KBIN/ksud" 0755 u:object_r:ksu_file:s0
put "$BIN/ksud.real" "$KBIN/ksud.real" 0755 u:object_r:ksu_file:s0
put "$BIN/busybox" "$KBIN/busybox" 0755 u:object_r:system_file:s0

rm -f "$ADB/ksud" 2>/dev/null
ln -s "$KBIN/ksud" "$ADB/ksud" || { echo "KSU_SETUP_FAIL: symlink ksud"; exit 1; }
ln -sfn "$ADB/ksud" "$KBIN/resetprop" 2>/dev/null

chmod 0755 "$ADB/ksu" "$KBIN" 2>/dev/null

# 恢复模块签名开关（loader 加载时临时清零过）
if [ -s /sys/module/module/parameters/sig_enforce ]; then
  _sig=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)
  if [ "$_sig" != "Y" ] && [ "$_sig" != "1" ]; then
    echo 1 > /sys/module/module/parameters/sig_enforce 2>/dev/null
    _sig=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)
  fi
  echo "sig_enforce=$_sig"
fi

echo "KSU_SETUP_OK"
exit 0