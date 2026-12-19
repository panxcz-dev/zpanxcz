#!/system/bin/sh
# ZPanxcz - module uninstall: stop daemon + namespace helper, remove runtime state.
pkill -f "zpanxczd daemon" 2>/dev/null
pkill -f "zpanxcz-mnt" 2>/dev/null
rm -rf /data/adb/zpanxcz
