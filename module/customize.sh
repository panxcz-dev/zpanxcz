#!/system/bin/sh
# ZPanxcz module installer hook (sourced by the root manager's update-binary).
# Follows the Magisk module template conventions used by the Zygisk Next
# module sample: refuses recovery installs, checks the device ABI and only
# installs the binaries matching it.

if [ "$BOOTMODE" != "true" ]; then
  abort "! Install from Magisk / KernelSU / APatch app, not recovery"
fi

ui_print "- ZPanxcz installer"
if [ -n "$KSU" ]; then
  ui_print "- Root manager: KernelSU/APatch ($KSU_VER_CODE)"
elif [ -n "$MAGISK_VER_CODE" ]; then
  ui_print "- Root manager: Magisk ($MAGISK_VER_CODE)"
else
  ui_print "! Unknown root manager, continuing"
fi

# Supported platforms for this build of the payload/injector.
case "$ARCH" in
  arm64) ABI=arm64 ;;
  x64) ABI=x86_64 ;;
  *) abort "! Unsupported architecture: ${ARCH:-unknown} (only arm64-v8a and x86_64 are supported)" ;;
esac
ui_print "- Device ABI: $ABI"

# Default Magisk extraction already placed everything in $MODPATH; drop the
# binaries for other ABIs so the module tree only carries what this device uses.
for a in arm64 x86_64; do
  [ "$a" = "$ABI" ] && continue
  rm -rf "$MODPATH/bin/$a" "$MODPATH/payload/$a"
done

ui_print "- Setting permissions"
chmod 0755 "$MODPATH/post-fs-data.sh" "$MODPATH/service.sh" "$MODPATH/uninstall.sh" 2>/dev/null
chmod 0644 "$MODPATH/module.prop" "$MODPATH/config.toml.default" "$MODPATH/sepolicy.rule" 2>/dev/null
chmod 0755 "$MODPATH/bin/$ABI" "$MODPATH/bin/$ABI/zpanxczd" 2>/dev/null
chmod 0644 "$MODPATH/payload/$ABI/libzpanxcz.so" 2>/dev/null
[ -f "$MODPATH/sepolicy.rule" ] && chcon u:object_r:magisk_file:s0 "$MODPATH/sepolicy.rule" 2>/dev/null

[ -x "$MODPATH/bin/$ABI/zpanxczd" ] || abort "! Missing daemon binary for $ABI"
[ -f "$MODPATH/payload/$ABI/libzpanxcz.so" ] || abort "! Missing payload for $ABI"

ui_print "- ZPanxcz installed. Edit /data/adb/zpanxcz/config.toml to whitelist packages."
ui_print "- Default policy is deny-all: no app sees Zygisk until you list it."
