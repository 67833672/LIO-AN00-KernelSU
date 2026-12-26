#!/usr/bin/env bash
# 云主机一键构建：appbuild → oneroot.apk（aapt2 / javac / d8 / zipalign / apksigner）
set -e
ROOT=/home/user/Doubao/chats/38458762664884482/Mate30Pro临时Root/appbuild
SDK=$HOME/android-sdk
BT=$SDK/build-tools/34.0.0
AJ=$SDK/platforms/android-33/android.jar
JDK=$HOME/jdk-17.0.21.1+2/bin
OUT=$ROOT/out
export JAVA_HOME=$HOME/jdk-17.0.21.1+2
export PATH=$JDK:$PATH

rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex"

echo "[1/5] javac"
"$JDK/javac" -encoding UTF-8 -source 8 -target 8 -nowarn -Xlint:none \
  -classpath "$AJ:$ROOT/lib/api.jar:$ROOT/lib/provider.jar:$ROOT/lib/aidl.jar:$ROOT/lib/shared.jar" \
  -d "$OUT/classes" "$ROOT/src/com/lio/oneroot/MainActivity.java"

echo "[2/5] d8"
"$JDK/java" -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 28 --lib "$AJ" \
  --output "$OUT/dex" \
  "$ROOT/lib/api.jar" "$ROOT/lib/provider.jar" "$ROOT/lib/aidl.jar" "$ROOT/lib/shared.jar" \
  $(find "$OUT/classes" -name '*.class')

echo "[3/5] aapt2 link"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$AJ" --manifest "$ROOT/AndroidManifest.xml" --auto-add-overlay

echo "[4/5] add assets + classes.dex"
python3 - "$OUT" "$ROOT" <<'PY'
import sys, os, zipfile
out, root = sys.argv[1], sys.argv[2]
apk = os.path.join(out, 'unsigned.apk')
z = zipfile.ZipFile(apk, 'a', zipfile.ZIP_DEFLATED)
for dp, dn, fn in os.walk(os.path.join(root, 'assets')):
    for f in fn:
        p = os.path.join(dp, f)
        rel = os.path.relpath(p, os.path.join(root, 'assets')).replace(os.sep, '/')
        z.write(p, 'assets/' + rel)
z.write(os.path.join(out, 'dex', 'classes.dex'), 'classes.dex')
z.close()
print('  added assets + classes.dex')
PY

echo "[5/5] zipalign + sign"
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
if [ ! -f "$ROOT/ks.ks" ]; then
  "$JDK/keytool" -genkeypair -keystore "$ROOT/ks.ks" -alias oneroot \
    -keyalg RSA -keysize 2048 -validity 10000 -storepass oneroot -keypass oneroot \
    -dname "CN=oneroot" >/dev/null 2>&1
fi
"$JDK/java" -jar "$BT/lib/apksigner.jar" sign --ks "$ROOT/ks.ks" --ks-pass pass:oneroot \
  --ks-key-alias oneroot --out "$ROOT/oneroot.apk" "$OUT/aligned.apk"
ls -la "$ROOT/oneroot.apk"
echo "[DONE]"
