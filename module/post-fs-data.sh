#!/system/bin/sh
# ZPanxcz - post-fs-data (runs before zygote is started).
MODDIR=${0%/*}
BASE=/data/adb/zpanxcz

mkdir -p "$BASE/run" "$BASE/logs"
chmod 0700 "$BASE" "$BASE/run" "$BASE/logs"
chown root:root "$BASE" "$BASE/run" "$BASE/logs"

# Publish the default config on first install; never overwrite user config.
if [ ! -f "$BASE/config.toml" ]; then
  cp -f "$MODDIR/config.toml.default" "$BASE/config.toml"
  chmod 0600 "$BASE/config.toml"
  chown root:root "$BASE/config.toml"
fi

# Make sure the files zygote must read have a context it is allowed to read.
# On Magisk the module tree is labelled magisk_file; mirror that for our
# runtime directory. On KernelSU/APatch the module dir context differs, so use
# the module directory itself as the reference when available.
REF=/data/adb/modules/zpanxcz
[ -d "$REF" ] || REF="$MODDIR"
chcon -R --reference="$REF" "$BASE" 2>/dev/null || chcon -R u:object_r:magisk_file:s0 "$BASE" 2>/dev/null

# Pick the daemon binary matching the device primary ABI.
ABI=$(getprop ro.product.cpu.abi)
case "$ABI" in
  arm64-v8a) ARCH=arm64 ;;
  armeabi-v7a|armeabi) ARCH=arm ;;
  x86_64) ARCH=x86_64 ;;
  x86) ARCH=x86 ;;
  *) ARCH=arm64 ;;
esac
BIN="$MODDIR/bin/$ARCH/zpanxczd"
[ -x "$BIN" ] || BIN="$MODDIR/bin/arm64/zpanxczd"

# Start the daemon as early as possible so it can attach to zygote before any
# application process exists.
if [ -x "$BIN" ]; then
  "$BIN" daemon >/dev/null 2>&1 &
fi
