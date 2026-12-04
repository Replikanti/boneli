#!/bin/sh
# Host features: what the boneli-sys host tests meet on this host (ADR-007
# D5), printed by the `sandbox` job of .github/workflows/ci.yml and by the
# kernel-floor leg in its guest (tools/floor-guest.sh, ADR-045). Prints
# facts only and never fails on a missing one. POSIX sh. Usage:
#
#   sh tools/host-features.sh [<workspace dir>]
#
# The workspace directory (default `.`) is where the tests write: its file
# system and block queue are printed.
set -u
ws=${1:-.}
uname -srm
echo "lsm: $(cat /sys/kernel/security/lsm 2>/dev/null || echo unreadable)"
for k in kernel/apparmor_restrict_unprivileged_userns user/max_user_namespaces \
         kernel/unprivileged_userns_clone kernel/perf_event_paranoid dev/tty/legacy_tiocsti \
         kernel/dmesg_restrict kernel/kptr_restrict kernel/yama/ptrace_scope \
         kernel/io_uring_disabled kernel/unprivileged_bpf_disabled kernel/cap_last_cap; do
  echo "$k = $(cat "/proc/sys/$k" 2>/dev/null || echo absent)"
done
cg=$(sed -n 's/^0:://p' /proc/self/cgroup)
echo "cgroup: $cg"
stat -c 'cgroup owner: %U (%u)' "/sys/fs/cgroup$cg"
echo "controllers: $(cat "/sys/fs/cgroup$cg/cgroup.controllers")"
echo "cgroup2 mount: $(awk '$5 == "/sys/fs/cgroup" { for (i = 7; $i != "-"; i++); print $(i + 1), $(i + 3) }' /proc/self/mountinfo)"
echo "user: $(id)"
# Huge pages (ADR-007, D2 and D7): what the hugetlb rows and
# hugetlbfs_source_refused meet on this host.
for k in nr_hugepages hugetlb_shm_group; do
  echo "vm.$k = $(cat "/proc/sys/vm/$k" 2>/dev/null || echo absent)"
done
echo "hugetlbfs: $(findmnt -rn -t hugetlbfs -o TARGET,OPTIONS 2>/dev/null | tr '\n' ' ' || true)"
# The module rows (ADR-007, D2): seccomp_rows tries them only where
# the module is there already, else they are host gaps.
echo "af_packet (/proc/net/packet): $( [ -e /proc/net/packet ] && echo present || echo absent)"
echo "bridge (/sys/module/bridge): $( [ -e /sys/module/bridge ] && echo present || echo absent)"
echo "8021q (/sys/module/8021q): $( [ -e /sys/module/8021q ] && echo present || echo absent)"
# The kTLS and TCP signature rows (ADR-007, D2): seccomp_rows
# decides the kTLS row by tcp_available_ulp, the TCP rows are gaps
# where the kernel lacks the options.
echo "tls (/sys/module/tls): $( [ -e /sys/module/tls ] && echo present || echo absent)"
echo "tcp ulps: $(cat /proc/sys/net/ipv4/tcp_available_ulp 2>/dev/null || echo absent)"
# The alarm clocks (census, alarm-rtc): an RTC device is what they
# need before their capability check.
echo "rtc: $(ls /sys/class/rtc 2>/dev/null | tr '\n' ' ' || true)"
# A readable config without a line for the option (6.1 has no TCP-AO)
# says so; only a config that cannot be read is `unreadable`.
config="/boot/config-$(uname -r)"
for k in CONFIG_TLS CONFIG_TCP_AO CONFIG_TCP_MD5SIG; do
  if [ -r "$config" ]; then
    echo "$k: $(grep -E "^(# )?${k}[= ]" "$config" || echo "absent from config")"
  else
    echo "$k: unreadable"
  fi
done
# The host preflight of LinuxSandbox (ADR-042, D9): module autoload, the
# runner's groups, and binfmt_misc entries with their flags and
# interpreters.
echo "kernel.modules_disabled = $(cat /proc/sys/kernel/modules_disabled 2>/dev/null || echo absent)"
echo "modprobe.d install lines: $(cat /etc/modprobe.d/*.conf /run/modprobe.d/*.conf /usr/local/lib/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf /lib/modprobe.d/*.conf 2>/dev/null | grep -c '^install ' || true)"
echo "groups: $(id -G)"
echo "namespaces: $(readlink /proc/self/ns/user /proc/self/ns/pid /proc/self/ns/mnt | tr '\n' ' ')"
echo "mount at /: own $(awk '$5 == "/" { m = $1 " " $4 } END { print m }' /proc/self/mountinfo), pid 1 $(awk '$5 == "/" { m = $1 " " $4 } END { print m }' /proc/1/mountinfo 2>/dev/null || echo unreadable)"
if [ -e /proc/sys/fs/binfmt_misc/status ]; then
  echo "binfmt_misc: $(cat /proc/sys/fs/binfmt_misc/status)"
  for e in /proc/sys/fs/binfmt_misc/*; do
    case ${e##*/} in status | register) continue ;; esac
    [ -f "$e" ] || continue
    echo "binfmt_misc ${e##*/}: $(sed -n '1p;/^interpreter /p;/^flags:/p' "$e" | tr '\n' ' ')"
  done
else
  echo "binfmt_misc: $( [ -d /proc/sys/fs/binfmt_misc ] && echo "not mounted" || echo absent)"
fi
# The statistics keeper (#54, ADR-007 D8): the flush threshold of a
# memory.stat read scales with online CPUs, the memcg dirty limits
# with memory, and the dirty intervals set the kernel's own flushes.
echo "nproc: $(nproc)"
# The CPU bound of the isolation suite (ADR-055, D4) assumes the
# scheduler tick runs on the spinning CPUs, which a nohz_full CPU of a
# kernel before about 6.6 could stop.
if [ -r /sys/devices/system/cpu/nohz_full ]; then
  nohz=$(cat /sys/devices/system/cpu/nohz_full)
  # The 6.1 floor kernel prints "(null)" for an empty mask.
  case $nohz in "" | "(null)") nohz=none ;; esac
  echo "nohz_full: $nohz"
else
  echo "nohz_full: absent"
fi
grep MemTotal /proc/meminfo
echo "lockdown: $(cat /sys/kernel/security/lockdown 2>/dev/null || echo absent)"
for k in dirty_ratio dirty_background_ratio dirty_bytes dirty_background_bytes \
         dirty_expire_centisecs dirty_writeback_centisecs; do
  echo "vm.$k = $(cat "/proc/sys/vm/$k" 2>/dev/null || echo absent)"
done
echo "workspace fs: $(findmnt -no MAJ:MIN,SOURCE,FSTYPE,OPTIONS -T "$ws" 2>/dev/null || echo absent)"
dev=$(findmnt -no MAJ:MIN -T "$ws" 2>/dev/null | head -n1 | tr -d ' ' || true)
q=""
if [ -n "$dev" ] && [ -d "/sys/dev/block/$dev" ]; then
  q="/sys/dev/block/$dev/queue"
  [ -d "$q" ] || q="/sys/dev/block/$dev/../queue"
fi
for f in logical_block_size max_sectors_kb max_hw_sectors_kb dma_alignment rotational scheduler; do
  echo "queue $f: $( [ -n "$q" ] && cat "$q/$f" 2>/dev/null || echo absent)"
done
lsblk -o NAME,MAJ:MIN,TYPE,FSTYPE,SIZE,MOUNTPOINTS || true
exit 0
