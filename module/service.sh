#!/system/bin/sh
# ZPanxcz - late_start service (fallback only; the daemon is normally started
# from post-fs-data.sh before zygote). Keeps the daemon alive across crashes
# and re-applies the config when the root manager restarts.
MODDIR=${0%/*}
BASE=/data/adb/zpanxcz

case "$(getprop ro.product.cpu.abi)" in
  arm64-v8a) ARCH=arm64 ;;
  armeabi-v7a|armeabi) ARCH=arm ;;
  x86_64) ARCH=x86_64 ;;
  x86) ARCH=x86 ;;
  *) ARCH=arm64 ;;
esac
BIN="$MODDIR/bin/$ARCH/zpanxczd"
[ -x "$BIN" ] || BIN="$MODDIR/bin/arm64/zpanxczd"

if [ -x "$BIN" ]; then
  if ! pgrep -f "zpanxczd daemon" >/dev/null 2>&1; then
    "$BIN" daemon >/dev/null 2>&1 &
  fi
fi
