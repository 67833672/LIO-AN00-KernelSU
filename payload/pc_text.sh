#!/system/bin/sh
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
grep -w _text /proc/kallsyms | head -1
echo 2 > /proc/sys/kernel/kptr_restrict 2>/dev/null
