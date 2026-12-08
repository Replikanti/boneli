#!/bin/sh
# The guest side of the kernel-floor leg (#144, ADR-045), run as the user
# `runner` in the VM that tools/floor-vm.sh booted, from
# /home/runner/floor/ next to host-features.sh and host-setup.sh (the
# host-setup block of CLAUDE.md). Steps:
#
#   features         Host features, plus the facts of the floor kernel
#   unprepared       probe::reports_expected_missing before the host is prepared
#   prepare          the host-setup block, as users run it
#   stacked          overlays over loop-mounted ext4 and a tmpfs, for the adapter's
#                    stacked_roots_on_real_overlays (ADR-049 D7)
#   tests            the four executables' host tests in one delegated scope,
#                    after stacked
#   bpfilter-check   the kernel has no bpfilter, and the unfiltered call shows it
#
# Inputs from the environment: FLOOR_EXES (boneli-sys's unit and
# integration test executables, boneli-sandbox-linux's unit tests and
# boneli-shim's host tests, comma-separated), FLOOR_COUNTS (their host
# test counts), FLOOR_SHIM (the static shim, for the tests step),
# FLOOR_EXPECT_MISSING, FLOOR_HOST_GAPS, FLOOR_EXPECT_REFUSED (optional,
# empty when unset), FLOOR_TARGET_DIR, FLOOR_BPFILTER, FLOOR_MODULES.
# Exits 2 on a refused input or a failed check, else with the failing
# command's code. POSIX sh, dash-safe.
set -eu
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)

refuse() {
  echo "floor-guest: $*" >&2
  exit 2
}

need() {
  eval "need_v=\${$1-}"
  [ -n "$need_v" ] || refuse "$1 is not set"
}

# --- checks (pure; tools/test-floor.sh calls them through `_t`) ----------------

# Every `test result:` line of the libtest output $1 is
# `test result: ok. $2 passed; 0 failed; 0 ignored; ...`, and there is one.
summary_ok() {
  awk -v want="$2" '
    /^test result: / {
      n++
      if ($0 !~ /^test result: ok\. [0-9]+ passed; 0 failed; 0 ignored; /) bad = 1
      else { split($0, f, " "); if (f[4] != want) bad = 1 }
    }
    END { exit (n >= 1 && !bad) ? 0 : 1 }' "$1"
}

# Every module of the comma-separated list $1 is loaded: a directory of its
# name under $2 (/sys/module), and `tls` also a word of the ULP list $3
# (tcp_available_ulp). cloud-init reports a failed modprobe of the last
# runcmd line at most, so this is the check.
modules_loaded() {
  case ,$1, in
    *,,*) echo "floor-guest: empty module name in '$1'" >&2; return 1 ;;
  esac
  for m in $(printf '%s\n' "$1" | tr ',' ' '); do
    [ -d "$2/$(printf '%s\n' "$m" | tr - _)" ] || {
      echo "floor-guest: module $m is not loaded" >&2
      return 1
    }
    if [ "$m" = tls ] && ! tr ' \t' '\n\n' < "$3" | grep -qx tls; then
      echo "floor-guest: tls is not in $3" >&2
      return 1
    fi
  done
}

# Whether the modules.dep or modules.builtin text $1 names a bpfilter
# module: the basename up to `.ko`, compressed or not, wherever it sits.
names_bpfilter() {
  awk '
    { sub(/\r$/, "") }
    $0 == "" { next }
    {
      p = $0; i = index(p, ":"); if (i) p = substr(p, 1, i - 1)
      n = split(p, a, "/")
      if (a[n] ~ /^bpfilter\.ko(\.(xz|zst|gz))?$/) found = 1
    }
    END { exit found ? 0 : 1 }' "$1"
}

# The bpfilter state `absent` (ADR-045 D5) from the kernel config $1, the
# module lists $2 and $3 and whether /sys/module/bpfilter exists ($4, 0/1).
bpfilter_absent() {
  grep -qx '# CONFIG_BPFILTER is not set' "$1" || {
    echo "floor-guest: the config does not say '# CONFIG_BPFILTER is not set'" >&2
    return 1
  }
  if grep -qE '^CONFIG_BPFILTER(_UMH)?=' "$1"; then
    echo "floor-guest: the config enables bpfilter" >&2
    return 1
  fi
  for f in "$2" "$3"; do
    [ -s "$f" ] && [ -r "$f" ] || {
      echo "floor-guest: $f is empty or cannot be read" >&2
      return 1
    }
    if names_bpfilter "$f"; then
      echo "floor-guest: $f names a bpfilter module" >&2
      return 1
    fi
  done
  [ "$4" = 0 ] || {
    echo "floor-guest: /sys/module/bpfilter exists" >&2
    return 1
  }
}

# The unfiltered bpfilter call's probe output $1 must say errno 95
# (EOPNOTSUPP): success or any other errno fails.
bpfilter_call_ok() {
  [ "$(grep -o 'BONELI_PROBE errno=[0-9-]*' "$1" | tr '\n' ' ')" = "BONELI_PROBE errno=95 " ]
}

# Whether the `dumpe2fs -h` output $1 has one `Filesystem features:` line
# and it lists fast_commit.
lists_fast_commit() {
  [ "$(grep -c '^Filesystem features:' "$1")" = 1 ] || {
    echo "floor-guest: $1 has no single 'Filesystem features:' line" >&2
    return 2
  }
  grep '^Filesystem features:' "$1" | tr ' \t' '\n\n' | grep -qx fast_commit
}

# The stacked step's two images are what they are named: the `dumpe2fs -h`
# output $1 (fc) lists fast_commit, $2 (nofc) does not.
features_ok() {
  rc=0
  lists_fast_commit "$1" || rc=$?
  [ "$rc" = 0 ] || {
    [ "$rc" = 2 ] || echo "floor-guest: $1 does not list fast_commit" >&2
    return 1
  }
  rc=0
  lists_fast_commit "$2" || rc=$?
  [ "$rc" = 1 ] || {
    [ "$rc" = 2 ] || echo "floor-guest: $2 lists fast_commit" >&2
    return 1
  }
}

# --- steps -------------------------------------------------------------------

exes() {
  need FLOOR_EXES
  unit=${FLOOR_EXES%%,*}
  exes_rest=${FLOOR_EXES#*,}
  integ=${exes_rest%%,*}
  exes_rest=${exes_rest#*,}
  adapter=${exes_rest%%,*}
  shim_tests=${exes_rest#*,}
  case $exes_rest in
    *,*) ;;
    *) refuse "FLOOR_EXES must name four executables" ;;
  esac
  case $shim_tests in
    *,*) refuse "FLOOR_EXES must name four executables" ;;
  esac
  [ -x "$unit" ] && [ -x "$integ" ] && [ -x "$adapter" ] && [ -x "$shim_tests" ] ||
    refuse "FLOOR_EXES must name four executables"
  [ "$(printf '%s\n' "$unit" "$integ" "$adapter" "$shim_tests" | sort -u | wc -l)" = 4 ] ||
    refuse "FLOOR_EXES must name four executables"
}

step_features() {
  need FLOOR_MODULES
  sh "$here/host-features.sh" "$HOME"
  echo "kernel: $(cat /proc/version)"
  echo "kernel package: $(dpkg-query -W -f '${Package} ${Version}' "linux-image-$(uname -r)" 2>/dev/null || echo unknown)"
  for k in kernel/modules_disabled kernel/unprivileged_userns_clone; do
    echo "$k = $(cat "/proc/sys/$k" 2>/dev/null || echo absent)"
  done
  echo "bpfilter config: $(grep -E '^(# )?CONFIG_BPFILTER(_UMH)?[= ]' "/boot/config-$(uname -r)" | tr '\n' ' ')"
  echo "bpfilter module: $( [ -e /sys/module/bpfilter ] && echo loaded || echo absent)"
  modules_loaded "$FLOOR_MODULES" /sys/module /proc/sys/net/ipv4/tcp_available_ulp ||
    refuse "the seed's modules are not all loaded: $FLOOR_MODULES"
  echo "modules loaded: $FLOOR_MODULES"
  echo "groups: $(id -G)"
  # One user without supplementary groups (ADR-007 D1): the seed sets none.
  [ "$(id -G)" = "$(id -g)" ] || refuse "the guest user has supplementary groups: $(id)"
}

step_unprepared() {
  exes
  need FLOOR_EXPECT_MISSING
  log=$(mktemp)
  rc=0
  env BONELI_SYS_EXPECT_MISSING="$FLOOR_EXPECT_MISSING" \
    "$integ" --ignored --exact probe::reports_expected_missing < /dev/null > "$log" 2>&1 || rc=$?
  cat "$log"
  [ "$rc" = 0 ] || return "$rc"
  # A filter that matches nothing passes 0 tests and exits 0.
  summary_ok "$log" 1 || refuse "probe::reports_expected_missing is not the one test that ran"
  rm -f "$log"
}

step_prepare() {
  need FLOOR_TARGET_DIR
  start=$(date +%s)
  rc=0
  # Step 4 too: the adapter's preflight is then expected to refuse nothing.
  TARGET_DIR=$FLOOR_TARGET_DIR RUN_USER=runner ENABLE_LINGER=1 MODPROBE_INSTALL=1 \
    sh -eu "$here/host-setup.sh" || rc=$?
  echo "host-setup took $(($(date +%s) - start)) s"
  return "$rc"
}

step_tests() {
  exes
  need FLOOR_COUNTS
  [ "$(printf '%s\n' "$FLOOR_COUNTS" | awk -F, '{ print NF }')" = 4 ] ||
    refuse "FLOOR_COUNTS must hold four counts"
  need FLOOR_HOST_GAPS
  need FLOOR_SHIM
  [ -x "$FLOOR_SHIM" ] || refuse "FLOOR_SHIM is not an executable: $FLOOR_SHIM"
  stacked=${FLOOR_STACKED_DIR-/mnt/boneli-stacked}
  [ -f "$stacked/ready" ] || refuse "no $stacked/ready: run the stacked step first"
  out=$(mktemp -d)
  rc=0
  XDG_RUNTIME_DIR="/run/user/$(id -u)" systemd-run --user --scope -q -p Delegate=yes \
    env BONELI_SYS_TEST_CGROUP=self BONELI_SYS_HOST_GAPS="$FLOOR_HOST_GAPS" \
    BONELI_SANDBOX_LINUX_EXPECT_REFUSED="${FLOOR_EXPECT_REFUSED-}" BONELI_SHIM_BINARY="$FLOOR_SHIM" \
    BONELI_SANDBOX_LINUX_STACKED="$stacked" \
    sh "$here/floor-guest.sh" _both "$out" "$unit" "$integ" "$adapter" "$shim_tests" < /dev/null || rc=$?
  [ "$rc" = 0 ] || refuse "the delegated scope failed ($rc)"
  n=1
  for exe in "$unit" "$integ" "$adapter" "$shim_tests"; do
    want=$(printf '%s\n' "$FLOOR_COUNTS" | cut -d, -f"$n")
    code=$(cat "$out/$n.rc")
    [ "$code" = 0 ] || { echo "floor-guest: $exe exited $code" >&2; rc=1; }
    summary_ok "$out/$n.log" "$want" || {
      echo "floor-guest: $exe: want 'test result: ok. $want passed; 0 failed; 0 ignored;', got:" >&2
      grep '^test result: ' "$out/$n.log" >&2 || echo "(no summary line)" >&2
      rc=1
    }
    [ "$rc" != 0 ] || echo "floor-guest: $exe: $want of $want host tests passed"
    n=$((n + 1))
  done
  rm -rf "$out"
  return "$rc"
}

# The fixtures of stacked_roots_on_real_overlays (ADR-049 D7): two ext4
# images of 128 MiB, one with fast commits, loop-mounted, a tmpfs, and
# overlays over each, as root inside the throwaway guest, and one overlay
# whose upper directory another overlay is mounted over (ADR-067). The
# test binaries stay unprivileged. `ready` is written last; `tests`
# refuses without it.
step_stacked() {
  # Variables for tools/test-floor.sh only.
  d=${FLOOR_STACKED_DIR-/mnt/boneli-stacked}
  img=${FLOOR_STACKED_IMAGES-/var/lib/boneli-stacked}
  sudo rm -f "$d/ready"
  sudo modprobe -a loop overlay
  echo "mke2fs: $(sudo mke2fs -V 2>&1 | head -n 1)"
  dir=$(mktemp -d)
  sudo mkdir -p "$img" "$d/fc" "$d/nofc" "$d/tmp" "$d/lower" "$d/stale" \
    "$d/ovl-fc" "$d/ovl-nofc" "$d/ovl-tmpfs" "$d/ovl-stale" "$d/ovl-mirror"
  # ADR-049's mkfs flags: no lazy init, so no background writes.
  sudo mkfs.ext4 -q -F -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 -O fast_commit "$img/fc.img" 128M
  sudo mkfs.ext4 -q -F -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 "$img/nofc.img" 128M
  for v in fc nofc; do
    # shellcheck disable=SC2024 # the output goes to the runner's own file
    sudo dumpe2fs -h "$img/$v.img" > "$dir/$v.txt" 2> /dev/null
    grep -E '^(Filesystem features|Total journal size|Total journal blocks|Fast commit length):' "$dir/$v.txt" | sed "s/^/$v: /"
  done
  features_ok "$dir/fc.txt" "$dir/nofc.txt" || refuse "the images do not differ in fast_commit as named"
  sudo mount -o loop "$img/fc.img" "$d/fc"
  sudo mount -o loop "$img/nofc.img" "$d/nofc"
  sudo mount -t tmpfs -o size=16m,mode=0755 tmpfs "$d/tmp"
  for v in fc nofc tmp; do
    sudo mkdir -p "$d/$v/ovl/upper" "$d/$v/ovl/work"
  done
  # ovl-fc names its upper directory through a symlink, as an operator
  # may; the kernel follows it.
  sudo ln -sfn fc "$d/fc-link"
  # No canonicalizing: mountinfo shows upperdir= as passed.
  sudo mount --no-canonicalize -t overlay overlay \
    -o "lowerdir=$d/lower,upperdir=$d/fc-link/ovl/upper,workdir=$d/fc/ovl/work" "$d/ovl-fc"
  sudo mount --no-canonicalize -t overlay overlay \
    -o "lowerdir=$d/lower,upperdir=$d/nofc/ovl/upper,workdir=$d/nofc/ovl/work" "$d/ovl-nofc"
  sudo mount --no-canonicalize -t overlay overlay \
    -o "lowerdir=$d/lower,upperdir=$d/tmp/ovl/upper,workdir=$d/tmp/ovl/work" "$d/ovl-tmpfs"
  # ovl-stale: its upper directory is fc/s/upper, reached through a bind
  # at stale when it was mounted; then nofc/s is bound over stale, so the
  # string upperdir= now leads to nofc/s/upper, where no mark appears.
  sudo mkdir -p "$d/fc/s/upper" "$d/fc/s/work" "$d/nofc/s/upper" "$d/fc/plain"
  sudo mount --bind "$d/fc/s" "$d/stale"
  sudo mount --no-canonicalize -t overlay overlay \
    -o "lowerdir=$d/lower,upperdir=$d/stale/upper,workdir=$d/stale/work" "$d/ovl-stale"
  sudo mount --bind "$d/nofc/s" "$d/stale"
  # ovl-mirror: an overlay with its upper directory on nofc, then a
  # read-only overlay of that directory and an empty one mounted over the
  # directory's path: the mark shows through it, and its type, overlay,
  # is listed nodev (ADR-067). An overlay without an upper layer needs two
  # lower ones; index=off, since its first lower is in use as an upper.
  sudo mkdir -p "$d/nofc/m/upper" "$d/nofc/m/work" "$d/nofc/m/empty"
  sudo mount --no-canonicalize -t overlay overlay \
    -o "lowerdir=$d/lower,upperdir=$d/nofc/m/upper,workdir=$d/nofc/m/work" "$d/ovl-mirror"
  sudo mount --no-canonicalize -t overlay overlay \
    -o "ro,index=off,lowerdir=$d/nofc/m/upper:$d/nofc/m/empty" "$d/nofc/m/upper"
  sudo chown runner:runner "$d/ovl-fc" "$d/ovl-nofc" "$d/ovl-tmpfs" "$d/ovl-stale" "$d/ovl-mirror" "$d/fc/plain"
  for m in fc nofc tmp ovl-fc ovl-nofc ovl-tmpfs ovl-stale stale ovl-mirror nofc/m/upper; do
    findmnt -n -o TARGET,FSTYPE,SOURCE,OPTIONS "$d/$m"
  done
  rm -rf "$dir"
  sudo touch "$d/ready"
  echo "floor-guest: stacked fixtures ready in $d"
}

# Inside the scope: the executables in turn, each one's output to the
# terminal and to $1/<n>.log, its exit code to $1/<n>.rc.
step_both() {
  out=$1
  shift
  n=1
  for exe in "$@"; do
    { code=0; "$exe" --ignored < /dev/null 2>&1 || code=$?; echo "$code" > "$out/$n.rc"; } | tee "$out/$n.log"
    n=$((n + 1))
  done
}

step_bpfilter_check() {
  exes
  need FLOOR_BPFILTER
  [ "$FLOOR_BPFILTER" = absent ] ||
    refuse "FLOOR_BPFILTER must be absent: a kernel with CONFIG_BPFILTER_UMH needs the kernel test first (ADR-045 D5)"
  rel=$(uname -r)
  dir=$(mktemp -d)
  sys=0
  # A root of its own for tools/test-floor.sh only.
  fs=${FLOOR_ROOT-}
  [ ! -e "$fs/sys/module/bpfilter" ] || sys=1
  bpfilter_absent "$fs/boot/config-$rel" "$fs/lib/modules/$rel/modules.dep" \
    "$fs/lib/modules/$rel/modules.builtin" "$sys" || refuse "the kernel has bpfilter"
  env -i BONELI_SYS_PROBE=bpfilter-call "$integ" --exact probe --nocapture --quiet \
    < /dev/null > "$dir/call.out" 2>&1 || true
  cat "$dir/call.out"
  bpfilter_call_ok "$dir/call.out" ||
    refuse "getsockopt(udp, IPPROTO_TCP, 64) without a filter did not give EOPNOTSUPP"
  [ ! -e "$fs/sys/module/bpfilter" ] || refuse "/sys/module/bpfilter appeared after the call"
  sudo dmesg > "$dir/dmesg" || refuse "dmesg cannot be read"
  [ -s "$dir/dmesg" ] || refuse "dmesg is empty"
  if grep -i bpfilter "$dir/dmesg"; then
    refuse "dmesg names bpfilter"
  fi
  rm -rf "$dir"
  echo "floor-guest: bpfilter absent: config, module lists and /sys/module before and after; the unfiltered call gave EOPNOTSUPP"
}

[ "$#" -ge 1 ] || refuse "usage: $0 <step>"
step=$1
shift
case $step in
  _t)
    case ${1-} in
      summary_ok | modules_loaded | names_bpfilter | bpfilter_absent | bpfilter_call_ok | features_ok) ;;
      *) refuse "no such check: ${1-}" ;;
    esac
    "$@"
    ;;
  _both) step_both "$@" ;;
  features) step_features ;;
  unprepared) step_unprepared ;;
  prepare) step_prepare ;;
  stacked) step_stacked ;;
  tests) step_tests ;;
  bpfilter-check) step_bpfilter_check ;;
  *) refuse "unknown step $step" ;;
esac
