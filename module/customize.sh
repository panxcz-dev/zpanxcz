#!/system/bin/sh
# ZPanxcz module installer hook (sourced by update-binary / Magisk installer).
# Runs in the module installer environment with $MODPATH set.

if [ "$BOOTMODE" != "true" ]; then
  abort "! Install from Magisk/KernelSU/APatch manager, not recovery"
fi

ui_print "- ZPanxcz: setting permissions"

# Daemon and payload are root-only.
chmod 0755 "$MODPATH/bin" 2>/dev/null
for abi in arm64 arm x86_64 x86; do
  [ -d "$MODPATH/bin/$abi" ] && chmod 0755 "$MODPATH/bin/$abi" "$MODPATH/bin/$abi/zpanxczd"
  [ -d "$MODPATH/payload/$abi" ] && chmod 0755 "$MODPATH/payload/$abi" && \
      chmod 0644 "$MODPATH/payload/$abi/libzpanxcz.so"
done

chmod 0755 "$MODPATH/post-fs-data.sh" "$MODPATH/service.sh" "$MODPATH/uninstall.sh"
chmod 0644 "$MODPATH/module.prop" "$MODPATH/config.toml.default" "$MODPATH/sepolicy.rule"
[ -f "$MODPATH/sepolicy.rule" ] && chcon u:object_r:magisk_file:s0 "$MODPATH/sepolicy.rule" 2>/dev/null

ui_print "- ZPanxcz installed. Edit /data/adb/zpanxcz/config.toml to whitelist packages."
ui_print "- Default policy is deny-all: no app sees Zygisk until you list it."
