#!/system/bin/sh
# usage: pc_load.sh <slide hex> <manager uid>
SLIDE=$1
MUID=$2
K=/data/local/tmp/ksu_pkg/ksu
cd $K || exit 1
./load_ko_lio_tas $K/kernelsu_tas_patched_v2.ko 0x$SLIDE "allow_shell=1 lio_fake_policy=1 lio_manager_uid=$MUID ksu_bitmap_enabled=0 su_domain=auto su_path=/data/adb/su su_redirect_path=/data/adb/su sr_stat_redirect=1"
