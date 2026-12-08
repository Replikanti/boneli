#!/bin/sh
# Tests of the kernel-floor leg's tooling (#144, ADR-045):
# tools/floor-vm.sh and tools/floor-guest.sh, offline and without a VM.
# Fakes of ssh, sleep, qemu-img and qemu-system-x86_64 stand in where a
# case needs them; a throwaway OpenPGP key signs the InRelease fixtures.
# Fixtures: tools/fixtures/floor/. Needs jq, gpg, gpgv, ar, ssh-keygen and
# xz, as floor.yml's runner has. POSIX sh, dash-safe. Usage:
#
#   sh tools/test-floor.sh
#
# Prints one line per case and ends with `OK: test-floor: N cases
# passed`; exits 1 when a case fails.
set -u
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
vm="$root/tools/floor-vm.sh"
guest="$root/tools/floor-guest.sh"
fx="$root/tools/fixtures/floor"
tmp=$(mktemp -d)
trap 'GNUPGHOME="$tmp/gnupg" gpgconf --kill gpg-agent 2>/dev/null; rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
out="$tmp/out"
err="$tmp/err"
passed=0
failed=0

# --- helpers ---------------------------------------------------------------

fail_msg() {
  printf '    %s\n' "$*" >&2
  return 1
}

run() {
  rc=0
  "$@" > "$out" 2> "$err" || rc=$?
}

want_rc() {
  [ "$rc" = "$1" ] || fail_msg "exit $rc, want $1; stderr: $(cat "$err")"
}

has() {
  grep -qF -- "$2" "$1" || fail_msg "$(basename "$1") lacks: $2"
}

hasnt() {
  if grep -qF -- "$2" "$1"; then
    fail_msg "$(basename "$1") has: $2"
  fi
}

check() {
  name=$1
  rm -f "$fakes"/*
  if ( "$name" ) > "$tmp/case.log" 2>&1; then
    passed=$((passed + 1))
    printf 'ok   %s\n' "$name"
  else
    failed=$((failed + 1))
    printf 'FAIL %s\n' "$name"
    sed 's/^/    /' "$tmp/case.log"
  fi
}

t() {
  run sh "$vm" _t "$@"
}

g() {
  run sh "$guest" _t "$@"
}

accept() {
  t "$@"
  [ "$rc" = 0 ] || fail_msg "refused: $*; stderr: $(cat "$err")"
}

reject() {
  t "$@"
  [ "$rc" != 0 ] || fail_msg "accepted: $*"
}

# A directory of fake commands that log their arguments to $fakes/calls.
fakes="$tmp/fakes"
mkdir -p "$fakes"
fake() {
  printf '#!/bin/sh\nprintf "%%s %%s\\n" "%s" "$*" >> "%s/calls"\n%s\n' "$1" "$fakes" "${2:-exit 0}" > "$fakes/$1"
  chmod +x "$fakes/$1"
}

hex() {
  printf "%$1s" '' | tr ' ' "$2"
}

# --- executables, counts, glibc ------------------------------------------------

four_test_executables() {
  # The real shape: boneli-sys's unit tests, integration tests and the
  # harness-less one, the adapter's unit tests, and boneli-shim's host
  # tests next to its unit tests (lib and bin), which are not taken, in
  # that order whatever order cargo reports them in.
  accept test_executables "$fx/cargo-ok.json" || return 1
  printf 'boneli_sys /w/target/debug/deps/boneli_sys-1a\nboneli_sys_tests /w/target/debug/deps/boneli_sys_tests-2b\nboneli_sandbox_linux /w/target/debug/deps/boneli_sandbox_linux-6f\nboneli_shim_tests /w/target/debug/deps/boneli_shim_tests-8e\n' > "$tmp/want"
  cmp -s "$out" "$tmp/want" || fail_msg "got: $(cat "$out")" || return 1
  for f in cargo-none.json cargo-one.json cargo-three.json cargo-repeated.json cargo-no-adapter.json cargo-adapter-extra.json \
    cargo-no-shim.json cargo-shim-units.json cargo-shim-repeated.json; do
    reject test_executables "$fx/$f" || return 1
  done
}

# The static shim the shim's host tests run in the guest (ADR-050): an
# absolute path to an executable file, recorded for `copy`, which refuses
# to run without it.
shim_binary_recorded() {
  w="$tmp/shimw"
  mkdir -p "$w/target/release"
  printf '#!/bin/sh\n' > "$w/target/release/boneli-shim"
  chmod +x "$w/target/release/boneli-shim"
  run env FLOOR_WORK="$w/work" sh "$vm" shim "$w/target/release/boneli-shim"
  want_rc 0 || return 1
  [ "$(cat "$w/work/shim")" = "$w/target/release/boneli-shim" ] || fail_msg "recorded: $(cat "$w/work/shim")" || return 1
  printf 'data\n' > "$w/target/release/plain"
  for bad in target/release/boneli-shim "$w/target/release/plain" "$w/target/release/no-such" "$w/target/a b" "$w/target/a,b"; do
    run env FLOOR_WORK="$w/work" sh "$vm" shim "$bad"
    want_rc 2 || return 1
  done
  run env FLOOR_WORK="$w/work" sh "$vm" shim "$w/target/release/boneli-shim" "$w/target/release/boneli-shim"
  want_rc 2 || return 1
  # copy: the executables and the block are there, the shim is not.
  rm -f "$w/work/shim"
  printf '%s\n' "$w/target/release/boneli-shim" > "$w/work/exes"
  printf 'true\n' > "$w/work/host-setup.sh"
  run env PATH="$fakes:$PATH" FLOOR_WORK="$w/work" sh "$vm" copy "$w/target"
  want_rc 2 || return 1
  has "$err" "run shim first" || return 1
  # floor.yml records the static build and hands it to the guest.
  # shellcheck disable=SC2016 # literal lines of the workflow
  has "$root/.github/workflows/floor.yml" 'sh tools/floor-vm.sh shim "$GITHUB_WORKSPACE/target/$SHIM_TARGET/release/boneli-shim"' || return 1
  # shellcheck disable=SC2016 # a literal line of the workflow
  has "$root/.github/workflows/floor.yml" '"FLOOR_SHIM=$(cat "$FLOOR_WORK/shim")"'
}

test_count_parse() {
  printf 'running 21 tests\ntest a ... ok\n\ntest result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 57 filtered out; finished in 10.86s\n\n' > "$tmp/ok.log"
  g summary_ok "$tmp/ok.log" 21
  want_rc 0 || return 1
  g summary_ok "$tmp/ok.log" 20
  [ "$rc" != 0 ] || fail_msg "21 passed counted as 20" || return 1
  printf 'test result: FAILED. 20 passed; 1 failed; 0 ignored; 0 measured; 57 filtered out; finished in 1s\n' > "$tmp/failed.log"
  g summary_ok "$tmp/failed.log" 20
  [ "$rc" != 0 ] || fail_msg "1 failed accepted" || return 1
  printf 'test result: ok. 20 passed; 0 failed; 1 ignored; 0 measured; 57 filtered out; finished in 1s\n' > "$tmp/ignored.log"
  g summary_ok "$tmp/ignored.log" 20
  [ "$rc" != 0 ] || fail_msg "1 ignored accepted" || return 1
  printf 'running 21 tests\n' > "$tmp/missing.log"
  g summary_ok "$tmp/missing.log" 21
  [ "$rc" != 0 ] || fail_msg "a missing summary accepted" || return 1
  { cat "$tmp/ok.log"; printf 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1s\n'; } > "$tmp/two.log"
  g summary_ok "$tmp/two.log" 21
  [ "$rc" != 0 ] || fail_msg "a disagreeing second summary accepted"
}

both_records_exit_codes() {
  # A failing executable must not stop the second one, and both exit codes
  # are recorded.
  mkdir -p "$tmp/both"
  printf '#!/bin/sh\necho first; exit 101\n' > "$tmp/both/a"
  printf '#!/bin/sh\necho second\n' > "$tmp/both/b"
  chmod +x "$tmp/both/a" "$tmp/both/b"
  run sh "$guest" _both "$tmp/both" "$tmp/both/a" "$tmp/both/b"
  want_rc 0 || return 1
  [ "$(cat "$tmp/both/1.rc") $(cat "$tmp/both/2.rc")" = "101 0" ] || fail_msg "exit codes not recorded" || return 1
  has "$tmp/both/1.log" first || return 1
  has "$tmp/both/2.log" second
}

unprepared_runs_exactly_one_test() {
  # A renamed test matches no filter: libtest prints `0 passed` and exits 0.
  mkdir -p "$tmp/unprep"
  unprep() {
    printf '#!/bin/sh\nprintf "test result: %s; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s\n"\nexit %s\n' "$1" "$2" > "$tmp/unprep/integ"
    chmod +x "$tmp/unprep/integ"
    run env FLOOR_EXES="/bin/true,$tmp/unprep/integ,/bin/sh,/bin/ls" FLOOR_EXPECT_MISSING=cgroup-not-delegated sh "$guest" unprepared
  }
  unprep 'ok. 1 passed' 0
  want_rc 0 || return 1
  unprep 'ok. 0 passed' 0
  [ "$rc" != 0 ] || fail_msg "a filter that matched nothing accepted" || return 1
  unprep 'ok. 2 passed' 0
  [ "$rc" != 0 ] || fail_msg "two tests accepted" || return 1
  unprep 'ok. 1 passed' 101
  want_rc 101 || return 1
  # The sandbox legs assert the same in ci.yml.
  awk '/^      - name: Unprepared runner$/ { f = 1; next } f && /^      - / { exit } f' "$root/.github/workflows/ci.yml" > "$tmp/unprep/ci"
  has "$tmp/unprep/ci" "grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored; '"
}

modules_are_loaded() {
  mkdir -p "$tmp/mods/sys/bridge" "$tmp/mods/sys/tls" "$tmp/mods/sys/nf_tables"
  printf 'espintcp mptcp tls\n' > "$tmp/mods/ulp"
  ml() { g modules_loaded "$1" "$tmp/mods/sys" "$tmp/mods/ulp"; }
  ml bridge,tls
  want_rc 0 || return 1
  ml nf-tables
  want_rc 0 || return 1
  # Any missing entry fails, the first, a middle one and the last.
  for bad in nope,bridge,tls bridge,nope,tls bridge,tls,nope bridg tls2 '' ',' bridge,,tls; do
    ml "$bad"
    [ "$rc" != 0 ] || fail_msg "accepted: $bad" || return 1
  done
  # tls loaded but not registered as a ULP, also by a look-alike.
  for ulp in 'espintcp mptcp' 'xtls tls2' ''; do
    printf '%s\n' "$ulp" > "$tmp/mods/ulp"
    ml bridge,tls
    [ "$rc" != 0 ] || fail_msg "ulp list accepted: $ulp" || return 1
    ml bridge
    want_rc 0 || return 1
  done
  g modules_loaded tls "$tmp/mods/sys" "$tmp/mods/no-such"
  [ "$rc" != 0 ] || fail_msg "no ULP list accepted" || return 1
  # floor.yml hands the list to the step.
  has "$root/.github/workflows/floor.yml" 'run features "FLOOR_MODULES=$FLOOR_MODULES"'
}

# The `tests` step as a whole: systemd-run runs what follows its options,
# the four executables print what they are told.
host_tests_end_to_end() {
  mkdir -p "$tmp/ht"
  # shellcheck disable=SC2016 # the stub's own variables
  fake systemd-run 'while [ "$1" != env ]; do shift; done; exec "$@"'
  exe() {
    # shellcheck disable=SC2016 # the stub's own variables
    printf '#!/bin/sh\necho "ran %s $* refused=$BONELI_SANDBOX_LINUX_EXPECT_REFUSED shim=$BONELI_SHIM_BINARY"\necho "stacked=$BONELI_SANDBOX_LINUX_STACKED"\nprintf "%%s\n" "%s"\nexit %s\n' "$1" "$2" "$3" > "$tmp/ht/$1"
    chmod +x "$tmp/ht/$1"
  }
  ok() { printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured; 7 filtered out; finished in 1s' "$1"; }
  ht() {
    run env PATH="$fakes:$PATH" FLOOR_EXES="$tmp/ht/unit,$tmp/ht/integ,$tmp/ht/adapter,$tmp/ht/shim" \
      FLOOR_COUNTS="${counts:-3,5,7,9}" FLOOR_HOST_GAPS=syslog FLOOR_EXPECT_REFUSED=binfmt-interpreter \
      FLOOR_SHIM="${shim-$tmp/ht/static}" FLOOR_STACKED_DIR="$tmp/ht-st" sh "$guest" tests
  }
  good() {
    exe unit "$(ok 3)" 0
    exe integ "$(ok 5)" 0
    exe adapter "$(ok 7)" 0
    exe shim "$(ok 9)" 0
  }
  printf '#!/bin/sh\n' > "$tmp/ht/static"
  chmod +x "$tmp/ht/static"
  # The stacked step ran: its ready file.
  mkdir -p "$tmp/ht-st"
  : > "$tmp/ht-st/ready"
  good
  ht
  want_rc 0 || return 1
  has "$out" "ran unit --ignored" || return 1
  has "$out" "ran integ --ignored" || return 1
  has "$out" "ran adapter --ignored refused=binfmt-interpreter shim=$tmp/ht/static" || return 1
  has "$out" "ran shim --ignored refused=binfmt-interpreter shim=$tmp/ht/static" || return 1
  has "$out" "floor-guest: $tmp/ht/unit: 3 of 3 host tests passed" || return 1
  has "$out" "floor-guest: $tmp/ht/integ: 5 of 5 host tests passed" || return 1
  has "$out" "floor-guest: $tmp/ht/adapter: 7 of 7 host tests passed" || return 1
  has "$out" "floor-guest: $tmp/ht/shim: 9 of 9 host tests passed" || return 1
  has "$out" "stacked=$tmp/ht-st" || return 1
  # Without the stacked step: refused before the scope.
  rm "$tmp/ht-st/ready"
  rm -f "$fakes/calls"
  ht
  want_rc 2 || return 1
  has "$err" "run the stacked step first" || return 1
  [ ! -e "$fakes/calls" ] || fail_msg "the scope started: $(cat "$fakes/calls")" || return 1
  : > "$tmp/ht-st/ready"
  # Each executable on its own: a failing exit code, a failed test with
  # exit code 0, a missing summary, too few and too many tests.
  for which in unit integ adapter shim; do
    case $which in
      unit) n=3 ;;
      integ) n=5 ;;
      adapter) n=7 ;;
      *) n=9 ;;
    esac
    for bad in exit failed none few many; do
      good
      case $bad in
        exit) exe "$which" "$(ok "$n")" 101 ;;
        failed) exe "$which" "test result: FAILED. $((n - 1)) passed; 1 failed; 0 ignored; 0 measured; 7 filtered out" 0 ;;
        none) exe "$which" "running $n tests" 0 ;;
        few) exe "$which" "$(ok $((n - 1)))" 0 ;;
        many) exe "$which" "$(ok $((n + 1)))" 0 ;;
      esac
      ht
      [ "$rc" != 0 ] || fail_msg "$which, $bad: accepted" || return 1
      hasnt "$out" "ht/$which: $n of $n host tests passed" || return 1
    done
  done
  # Three executables, five, three counts, or no shim are refused.
  good
  run env PATH="$fakes:$PATH" FLOOR_EXES="$tmp/ht/unit,$tmp/ht/integ,$tmp/ht/adapter" FLOOR_COUNTS=3,5,7 \
    FLOOR_HOST_GAPS=syslog FLOOR_SHIM="$tmp/ht/static" sh "$guest" tests
  want_rc 2 || return 1
  run env PATH="$fakes:$PATH" FLOOR_EXES="$tmp/ht/unit,$tmp/ht/integ,$tmp/ht/adapter,$tmp/ht/shim,$tmp/ht/unit" \
    FLOOR_COUNTS=3,5,7,9,3 FLOOR_HOST_GAPS=syslog FLOOR_SHIM="$tmp/ht/static" sh "$guest" tests
  want_rc 2 || return 1
  run env PATH="$fakes:$PATH" FLOOR_EXES="$tmp/ht/unit,$tmp/ht/integ,$tmp/ht/adapter,$tmp/ht/unit" \
    FLOOR_COUNTS=3,5,7,3 FLOOR_HOST_GAPS=syslog FLOOR_SHIM="$tmp/ht/static" sh "$guest" tests
  want_rc 2 || return 1
  counts=3,5,7
  ht
  counts=""
  want_rc 2 || return 1
  for shim in "" "$tmp/ht/no-such"; do
    ht
    want_rc 2 || return 1
  done
  unset shim
  # A scope that does not start.
  good
  fake systemd-run 'exit 1'
  ht
  [ "$rc" != 0 ] || fail_msg "a failed scope accepted" || return 1
  # floor.yml asserts the lines again, from the runner's own counts.
  # shellcheck disable=SC2016 # a literal line of the workflow
  has "$root/.github/workflows/floor.yml" 'grep -qxF "floor-guest: $exe: $want of $want host tests passed" "$out"'
}

# The `prepare` step runs the host-setup block as users run it, with step 4
# (MODPROBE_INSTALL=1): the adapter's preflight then refuses nothing in the
# guest but Yama's scope of the stock image (ADR-060), which floor.yml's
# expect-refused asserts.
prepare_runs_step_4() {
  mkdir -p "$tmp/prep"
  cp "$guest" "$tmp/prep/floor-guest.sh"
  # shellcheck disable=SC2016 # the stub's own variables
  printf 'echo "setup TARGET_DIR=$TARGET_DIR RUN_USER=$RUN_USER ENABLE_LINGER=$ENABLE_LINGER MODPROBE_INSTALL=${MODPROBE_INSTALL-unset}"\n' > "$tmp/prep/host-setup.sh"
  run env FLOOR_TARGET_DIR=/w/target sh "$tmp/prep/floor-guest.sh" prepare
  want_rc 0 || return 1
  has "$out" "setup TARGET_DIR=/w/target RUN_USER=runner ENABLE_LINGER=1 MODPROBE_INSTALL=1"
}

# The `features` step: the results of its two assertions reach its exit.
features_end_to_end() {
  mkdir -p "$tmp/fe"
  cp "$guest" "$tmp/fe/floor-guest.sh"
  printf 'echo "the host features"\n' > "$tmp/fe/host-features.sh"
  fe() {
    # shellcheck disable=SC2016 # the stub's own variable
    fake id 'case $1 in -G) echo "'"$2"'" ;; -g) echo 1000 ;; *) echo "uid=1000" ;; esac'
    run env PATH="$fakes:$PATH" FLOOR_MODULES="$1" sh "$tmp/fe/floor-guest.sh" features
  }
  # /sys/module/kernel is on every host.
  fe kernel 1000
  want_rc 0 || return 1
  has "$out" "the host features" || return 1
  has "$out" "modules loaded: kernel" || return 1
  fe kernel,no_such_module 1000
  want_rc 2 || return 1
  has "$err" "not all loaded" || return 1
  fe kernel "1000 27"
  want_rc 2 || return 1
  has "$err" "supplementary groups"
}

# The two images' `dumpe2fs -h` outputs: fc lists fast_commit, nofc not.
stacked_features() {
  feat() { printf 'Filesystem volume name:   <none>\nFilesystem features:      %s\nTotal journal size:       16M\n' "$2" > "$tmp/$1"; }
  feat fc 'has_journal ext_attr fast_commit extent 64bit metadata_csum'
  feat nofc 'has_journal ext_attr extent 64bit metadata_csum'
  g features_ok "$tmp/fc" "$tmp/nofc"
  want_rc 0 || return 1
  g features_ok "$tmp/nofc" "$tmp/nofc"
  [ "$rc" != 0 ] || fail_msg "fc without fast_commit accepted" || return 1
  has "$err" "does not list fast_commit" || return 1
  g features_ok "$tmp/fc" "$tmp/fc"
  [ "$rc" != 0 ] || fail_msg "nofc with fast_commit accepted" || return 1
  has "$err" "lists fast_commit" || return 1
  # A word that only contains the name, and no features line.
  feat fc 'has_journal no_fast_commit_x extent'
  g features_ok "$tmp/fc" "$tmp/nofc"
  [ "$rc" != 0 ] || fail_msg "a look-alike feature accepted" || return 1
  printf 'Total journal size: 16M\n' > "$tmp/none"
  g features_ok "$tmp/none" "$tmp/nofc"
  [ "$rc" != 0 ] || fail_msg "no features line accepted" || return 1
  feat fc 'has_journal fast_commit'
  g features_ok "$tmp/fc" "$tmp/none"
  [ "$rc" != 0 ] || fail_msg "no features line for nofc accepted" || return 1
}

# The `stacked` step with fake sudo (runs what follows), modprobe, mke2fs,
# mkfs.ext4, dumpe2fs, mount, chown and findmnt: the commands in order, a
# refusal when an image is not what it is named, `ready` written last.
stacked_step() {
  st="$tmp/st"
  # shellcheck disable=SC2016 # the stub's own variables
  stub_dumpe2fs='case "$*" in *nofc.img*) f="has_journal extent" ;; *) f="has_journal fast_commit extent" ;; esac
[ -z "${SWAP_FEATURES-}" ] || case "$*" in *nofc.img*) f="has_journal fast_commit" ;; *) f="has_journal" ;; esac
printf "Filesystem features:      %s\nTotal journal size:       16M\nFast commit length:       64\n" "$f"'
  stacked() {
    rm -rf "$st"
    rm -f "$fakes"/*
    # shellcheck disable=SC2016 # the stub's own variables
    fake sudo 'exec "$@"'
    for c in modprobe mkfs.ext4 mount chown findmnt; do fake "$c"; done
    fake mke2fs 'echo "mke2fs 1.47.0 (5-Feb-2023)"'
    fake dumpe2fs "$stub_dumpe2fs"
    run env PATH="$fakes:$PATH" FLOOR_STACKED_DIR="$st/mnt" FLOOR_STACKED_IMAGES="$st/img" "$@" \
      sh "$guest" stacked
  }
  stacked
  want_rc 0 || return 1
  d="$st/mnt"
  i="$st/img"
  mk='mkfs.ext4 -q -F -b 4096 -E lazy_itable_init=0,lazy_journal_init=0'
  for line in "modprobe -a loop overlay" "$mk -O fast_commit $i/fc.img 128M" "$mk $i/nofc.img 128M" \
              "mount -o loop $i/fc.img $d/fc" "mount -o loop $i/nofc.img $d/nofc" \
              "mount -t tmpfs -o size=16m,mode=0755 tmpfs $d/tmp" \
              "mount --no-canonicalize -t overlay overlay -o lowerdir=$d/lower,upperdir=$d/fc-link/ovl/upper,workdir=$d/fc/ovl/work $d/ovl-fc" \
              "mount --no-canonicalize -t overlay overlay -o lowerdir=$d/lower,upperdir=$d/nofc/ovl/upper,workdir=$d/nofc/ovl/work $d/ovl-nofc" \
              "mount --no-canonicalize -t overlay overlay -o lowerdir=$d/lower,upperdir=$d/tmp/ovl/upper,workdir=$d/tmp/ovl/work $d/ovl-tmpfs" \
              "chown runner:runner $d/ovl-fc $d/ovl-nofc $d/ovl-tmpfs $d/ovl-stale $d/ovl-mirror $d/fc/plain"; do
    grep -qxF -- "$line" "$fakes/calls" || fail_msg "calls lack: $line" || return 1
  done
  # ovl-stale between the two binds at stale.
  grep -E '^mount (--bind|--no-canonicalize -t overlay overlay -o .*ovl-stale$)' "$fakes/calls" |
    sed "s|$d/||g" > "$tmp/stale"
  printf '%s\n' 'mount --bind fc/s stale' \
    'mount --no-canonicalize -t overlay overlay -o lowerdir=lower,upperdir=stale/upper,workdir=stale/work ovl-stale' \
    'mount --bind nofc/s stale' > "$tmp/stale.want"
  cmp -s "$tmp/stale" "$tmp/stale.want" || fail_msg "stale mounts: $(cat "$tmp/stale")" || return 1
  # ovl-mirror, then a read-only overlay of its upper directory over that
  # directory's path (ADR-067).
  grep -E '^mount .*(ovl-mirror|nofc/m/upper)$' "$fakes/calls" | sed "s|$d/||g" > "$tmp/mirror"
  printf '%s\n' \
    'mount --no-canonicalize -t overlay overlay -o lowerdir=lower,upperdir=nofc/m/upper,workdir=nofc/m/work ovl-mirror' \
    'mount --no-canonicalize -t overlay overlay -o ro,index=off,lowerdir=nofc/m/upper:nofc/m/empty nofc/m/upper' > "$tmp/mirror.want"
  cmp -s "$tmp/mirror" "$tmp/mirror.want" || fail_msg "mirror mounts: $(cat "$tmp/mirror")" || return 1
  [ "$(readlink "$d/fc-link")" = fc ] || fail_msg "fc-link: $(readlink "$d/fc-link")" || return 1
  [ "$(tail -n 1 "$fakes/calls")" = "sudo touch $d/ready" ] ||
    fail_msg "ready is not written last: $(tail -n 1 "$fakes/calls")" || return 1
  [ -f "$d/ready" ] || fail_msg "no ready file" || return 1
  has "$out" "fc: Filesystem features:      has_journal fast_commit extent" || return 1
  has "$out" "fc: Fast commit length:       64" || return 1
  has "$out" "nofc: Total journal size:       16M" || return 1
  has "$out" "mke2fs: mke2fs 1.47.0" || return 1
  # Images that are not what they are named: refused, no ready, no mount.
  stacked SWAP_FEATURES=1
  want_rc 2 || return 1
  has "$err" "do not differ in fast_commit" || return 1
  [ ! -e "$d/ready" ] || fail_msg "ready written after a refusal" || return 1
  hasnt "$fakes/calls" "mount " || return 1
  # A failing mount stops the step before ready.
  stacked
  fake mount 'case "$*" in *ovl-nofc*) exit 32 ;; esac'
  run env PATH="$fakes:$PATH" FLOOR_STACKED_DIR="$st/mnt" FLOOR_STACKED_IMAGES="$st/img" sh "$guest" stacked
  [ "$rc" != 0 ] || fail_msg "a failed mount accepted" || return 1
  [ ! -e "$d/ready" ] || fail_msg "ready written after a failed mount" || return 1
  # floor.yml runs the step before the host tests and looks for the
  # host test's summary line.
  has "$root/.github/workflows/floor.yml" 'run: sh tools/floor-vm.sh run stacked' || return 1
  has "$root/.github/workflows/floor.yml" 'stacked_roots_on_real_overlays: 8 of 8 verdicts as expected'
}

glibc_version_order() {
  for pair in "2.4 2.34" "2.34 2.36" "2.4 2.36" "2.36 2.36" "2.2.5 2.3" "2.34 2.34.0"; do
    # shellcheck disable=SC2086 # two words
    accept version_le $pair || return 1
  done
  for pair in "2.34 2.4" "2.36 2.34" "2.37 2.36" "2.34.1 2.34"; do
    # shellcheck disable=SC2086 # two words
    reject version_le $pair || return 1
  done
  accept glibc_max "$fx/readelf-ok.txt" || return 1
  [ "$(cat "$out")" = 2.34 ] || fail_msg "newest need: $(cat "$out"), want 2.34 (2.4 sorts below)"
}

glibc_too_new_refused() {
  # A weak need counts, and the newest one decides.
  accept glibc_max "$fx/readelf-weak.txt" || return 1
  [ "$(cat "$out")" = 2.38 ] || fail_msg "newest need: $(cat "$out"), want the weak 2.38" || return 1
  reject version_le 2.38 2.36 || return 1
  reject glibc_max "$fx/readelf-private.txt" || return 1
  reject glibc_max "$fx/readelf-static.txt" || return 1
  # Through the subcommand: the executable and its need are named.
  work="$tmp/glibc"
  mkdir -p "$work" "$tmp/bin-glibc"
  printf '#!/bin/sh\n' > "$tmp/bin-glibc/exe"
  chmod +x "$tmp/bin-glibc/exe"
  printf '%s\n' "$tmp/bin-glibc/exe" > "$work/exes"
  printf '#!/bin/sh\ncat "%s"\n' "$fx/readelf-weak.txt" > "$fakes/readelf"
  chmod +x "$fakes/readelf"
  rc=0
  PATH="$fakes:$PATH" FLOOR_WORK="$work" FLOOR_GUEST_GLIBC=2.36 sh "$vm" glibc-check > "$out" 2> "$err" || rc=$?
  rm -f "$fakes/readelf"
  want_rc 2 || return 1
  has "$err" "needs GLIBC_2.38, the guest has 2.36" || return 1
  has "$err" "$tmp/bin-glibc/exe"
}

# --- the image pin -------------------------------------------------------------

pin_format() {
  accept pin_ok "$(hex 128 a)" || return 1
  accept pin_ok "$(hex 64 0)$(hex 64 f)" || return 1
  for bad in "$(hex 128 A)" "$(hex 127 a)" "$(hex 129 a)" "sha512:$(hex 128 a)" "$(hex 64 a)" "" "$(hex 127 a)g"; do
    reject pin_ok "$bad" || return 1
  done
}

image_file() {
  printf 'not a real image\n' > "$tmp/image.qcow2"
  sha512sum < "$tmp/image.qcow2" | cut -d' ' -f1
}

pin_match() {
  pin=$(image_file)
  ln -s "$tmp/image.qcow2" "$tmp/link.qcow2"
  run env FLOOR_WORK="$tmp/w" FLOOR_IMAGE="$tmp/link.qcow2" FLOOR_IMAGE_SHA512="$pin" sh "$vm" fetch
  want_rc 0 || return 1
  cmp -s "$tmp/image.qcow2" "$tmp/w/image.qcow2" || fail_msg "image not copied" || return 1
  [ -z "$(find "$tmp/w/image.qcow2" -perm /222)" ] || fail_msg "the fetched image is writable"
}

pin_mismatch_refuses_before_boot() {
  pin=$(image_file)
  wrong=$(hex 128 0)
  run env FLOOR_WORK="$tmp/w" FLOOR_IMAGE="$tmp/image.qcow2" FLOOR_IMAGE_SHA512="$wrong" sh "$vm" fetch
  want_rc 2 || return 1
  has "$err" "$pin" || return 1
  has "$err" "$wrong" || return 1
  [ ! -e "$tmp/w/image.qcow2" ] || fail_msg "a mismatching image was kept" || return 1
  # boot checks the pin again before any overlay or QEMU: an image that
  # changed after fetch is refused.
  mkdir -p "$tmp/b"
  printf 'changed\n' > "$tmp/b/image.qcow2"
  : > "$tmp/b/seed.iso"
  fake qemu-img
  fake qemu-system-x86_64
  fake ssh "exit 255"
  fake sleep
  run env PATH="$fakes:$PATH" FLOOR_KVM=/dev/null FLOOR_WORK="$tmp/b" FLOOR_ARCH=x86_64 \
    FLOOR_IMAGE_SHA512="$pin" FLOOR_KERNEL_RELEASE=6.1.0-56-amd64 sh "$vm" boot
  want_rc 2 || return 1
  has "$err" "$pin" || return 1
  if grep -q "^qemu" "$fakes/calls" 2> /dev/null; then fail_msg "QEMU tools ran: $(cat "$fakes/calls")"; return 1; fi
  [ ! -e "$tmp/b/overlay.qcow2" ] || fail_msg "an overlay was created"
}

image_source() {
  accept image_source "https://cloud.debian.org/images/cloud/bookworm/20261117-2665/debian-12-generic-amd64-20261117-2665.qcow2" || return 1
  image_file > /dev/null
  ln -s "$tmp/image.qcow2" "$tmp/src-link"
  accept image_source "$tmp/src-link" || return 1
  [ "$(cat "$out")" = "$(realpath "$tmp/image.qcow2")" ] || fail_msg "symlink not resolved: $(cat "$out")" || return 1
  for bad in "http://cloud.debian.org/x.qcow2" "file://$tmp/image.qcow2" "file:$tmp/image.qcow2" \
             "ftp://x/y" "https://x/a b" "https://" "" "$tmp/missing.qcow2"; do
    reject image_source "$bad" || return 1
  done
}

kernel_release_exact() {
  printf '6.1.0-56-amd64\n' > "$tmp/uname"
  accept release_exact "$tmp/uname" 6.1.0-56-amd64 || return 1
  for got in '6.1.0-56-cloud-amd64\n' '6.1.0-56-rt-amd64\n' '6.1.0-56\n' '6.1.0-56-amd64  \n' \
             '6.1.0-56-amd64' '6.1.0-56-amd64\n\n'; do
    # shellcheck disable=SC2059 # the fixtures are format strings
    printf "$got" > "$tmp/uname"
    reject release_exact "$tmp/uname" 6.1.0-56-amd64 || return 1
  done
}

# --- the signed archive ----------------------------------------------------------

key=""
gpg_key() {
  # Each case runs in a subshell: the key is made once, its name kept.
  [ ! -s "$tmp/key.fpr" ] || key=$(cat "$tmp/key.fpr")
  if [ -z "$key" ]; then
    mkdir -p "$tmp/gnupg"
    chmod 700 "$tmp/gnupg"
    GNUPGHOME="$tmp/gnupg" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
      --quick-gen-key 'floor test <floor@example.invalid>' ed25519 sign never 2> /dev/null || return 1
    key=$(GNUPGHOME="$tmp/gnupg" gpg --batch --with-colons --list-keys 2> /dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    printf '%s\n' "$key" > "$tmp/key.fpr"
    GNUPGHOME="$tmp/gnupg" gpg --batch --export --armor > "$tmp/key.asc"
    GNUPGHOME="$tmp/gnupg" gpg --batch --export > "$tmp/keyring.gpg"
  fi
}

clearsign() {
  GNUPGHOME="$tmp/gnupg" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
    --clearsign --output "$2" "$1"
}

inrelease_status() {
  accept status_ok "$fx/gpgv-status-debian.txt" 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0 || return 1
  # The subkey's fingerprint is not the primary's.
  reject status_ok "$fx/gpgv-status-debian.txt" B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8 || return 1
  for f in gpgv-status-goodsig-only.txt gpgv-status-expkeysig.txt gpgv-status-revkeysig.txt \
           gpgv-status-badsig.txt gpgv-status-errsig-only.txt gpgv-status-validsig-other.txt; do
    reject status_ok "$fx/$f" 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0 || return 1
  done
  # The primary must be the last field of the line.
  sed '/ VALIDSIG /s/$/ extra/' "$fx/gpgv-status-debian.txt" > "$tmp/status.extra"
  reject status_ok "$tmp/status.extra" 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0
}

inrelease_signed_text_only() {
  gpg_key || fail_msg "cannot make a test key" || return 1
  accept key_fpr "$tmp/key.asc" || return 1
  [ "$(cat "$out")" = "$key" ] || fail_msg "key_fpr: $(cat "$out"), want $key" || return 1
  cat "$tmp/key.asc" "$tmp/key.asc" > "$tmp/two.asc"
  reject key_fpr "$tmp/two.asc" || return 1
  clearsign "$fx/release.txt" "$tmp/InRelease" || return 1
  # A forged SHA256 section after the signature block.
  { cat "$tmp/InRelease"; printf 'SHA256:\n %s 1 main/binary-amd64/Packages.xz\n' "$(hex 64 e)"; } > "$tmp/InRelease.forged"
  accept signed_text "$tmp/InRelease.forged" "$tmp/keyring.gpg" "$key" "$tmp/Release" || return 1
  accept index_hash "$tmp/Release" main/binary-amd64/Packages.xz || return 1
  [ "$(cat "$out")" = "3270180ecdda96293c01e88e1cfab407eb8cadf723035c7f4568f7d4676ac31c 375004" ] ||
    fail_msg "the forged line changed the hash: $(cat "$out")" || return 1
  hasnt "$tmp/Release" "$(hex 64 e)" || return 1
  # The same in front of the signed message.
  { printf 'SHA256:\n %s 1 main/binary-amd64/Packages.xz\n\n' "$(hex 64 e)"; cat "$tmp/InRelease"; } > "$tmp/InRelease.front"
  accept signed_text "$tmp/InRelease.front" "$tmp/keyring.gpg" "$key" "$tmp/Release" || return 1
  hasnt "$tmp/Release" "$(hex 64 e)" || return 1
  # A changed signed line breaks the signature, and another key does not do.
  sed 's/^ 3270180e/ 3270180f/' "$tmp/InRelease" > "$tmp/InRelease.bad"
  reject signed_text "$tmp/InRelease.bad" "$tmp/keyring.gpg" "$key" "$tmp/Release" || return 1
  [ ! -e "$tmp/Release" ] || fail_msg "signed text kept after a bad signature" || return 1
  reject signed_text "$tmp/InRelease" "$tmp/keyring.gpg" 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0 "$tmp/Release"
}

inrelease_index_hash() {
  accept index_hash "$fx/release.txt" main/binary-amd64/Packages.xz || return 1
  [ "$(cat "$out")" = "3270180ecdda96293c01e88e1cfab407eb8cadf723035c7f4568f7d4676ac31c 375004" ] ||
    fail_msg "got $(cat "$out")" || return 1
  # Lines of another section do not count; two lines in SHA256 are refused.
  { sed -n '1,11p' "$fx/release.txt"
    printf 'MD5Sum:\n %s   375004 main/binary-amd64/Packages.xz\n' "$(hex 32 1)"
    sed -n '12,$p' "$fx/release.txt"; } > "$tmp/md5.txt"
  accept index_hash "$tmp/md5.txt" main/binary-amd64/Packages.xz || return 1
  [ "$(cat "$out")" = "3270180ecdda96293c01e88e1cfab407eb8cadf723035c7f4568f7d4676ac31c 375004" ] ||
    fail_msg "MD5Sum line taken: $(cat "$out")" || return 1
  { cat "$fx/release.txt"; printf 'SHA256:\n %s 1 main/binary-amd64/Packages.xz\n' "$(hex 64 e)"; } > "$tmp/two.txt"
  reject index_hash "$tmp/two.txt" main/binary-amd64/Packages.xz || return 1
  reject index_hash "$fx/release.txt" main/binary-arm64/Packages.xz || return 1
  printf 'SHA256:\n %s 375004 main/binary-amd64/Packages.xz\n' "$(hex 64 G)" > "$tmp/badhex.txt"
  reject index_hash "$tmp/badhex.txt" main/binary-amd64/Packages.xz || return 1
  # The size counts.
  printf 'xz' > "$tmp/small"
  reject digest_ok "$tmp/small" "$(sha256sum < "$tmp/small" | cut -d' ' -f1)" 3 || return 1
  accept digest_ok "$tmp/small" "$(sha256sum < "$tmp/small" | cut -d' ' -f1)" 2
}

packages_stanza() {
  accept packages_stanza "$fx/packages.txt" linux-image-6.1.0-56-amd64 6.1.192-2 || return 1
  [ "$(cat "$out")" = "pool/updates/main/l/linux-signed-amd64/linux-image-6.1.0-56-amd64_6.1.192-2_amd64.deb a86e2049672f52354c4536a089203b6c82639420424d31c91cf31a181fd4d8f1 70550672" ] ||
    fail_msg "got $(cat "$out")" || return 1
  # Prefix look-alikes and another version do not match.
  reject packages_stanza "$fx/packages.txt" linux-image-6.1.0-56 6.1.192-2 || return 1
  reject packages_stanza "$fx/packages.txt" linux-image-6.1.0-56-amd64 6.1.192 || return 1
  # Two matching stanzas.
  { cat "$fx/packages.txt"; printf '\n'; sed -n '/^Package: linux-image-6.1.0-56-amd64$/,/^$/p' "$fx/packages.txt"; } > "$tmp/two.txt"
  reject packages_stanza "$tmp/two.txt" linux-image-6.1.0-56-amd64 6.1.192-2 || return 1
  stanza() {
    printf 'Package: p\nVersion: 1\nFilename: %s\nSize: 3\nSHA256: %s\n' "$1" "$2" > "$tmp/one.txt"
  }
  good=$(hex 64 a)
  stanza pool/main/p/p_1_amd64.deb "$good"
  accept packages_stanza "$tmp/one.txt" p 1 || return 1
  for f in main/p.deb pool/../etc/p.deb pool/./p.deb pool/a/.. 'pool/a b.deb' 'pool/a;b.deb' '/pool/p.deb'; do
    stanza "$f" "$good"
    reject packages_stanza "$tmp/one.txt" p 1 || return 1
  done
  for s in "$(hex 64 A)" "$(hex 63 a)" "$(hex 65 a)"; do
    stanza pool/main/p/p_1_amd64.deb "$s"
    reject packages_stanza "$tmp/one.txt" p 1 || return 1
  done
}

deb_members() {
  mkdir "$tmp/deb"
  (cd "$tmp/deb" && printf '2.0\n' > debian-binary && : > control.tar.xz && : > data.tar.xz && : > data.tar.zst &&
    ar rc ok.deb debian-binary control.tar.xz data.tar.xz &&
    ar rc order.deb debian-binary data.tar.xz control.tar.xz &&
    ar rc extra.deb debian-binary control.tar.xz data.tar.xz data.tar.zst &&
    ar rc zst.deb debian-binary control.tar.xz data.tar.zst &&
    ar rc short.deb debian-binary control.tar.xz) || return 1
  accept deb_members "$tmp/deb/ok.deb" || return 1
  for d in order extra zst short; do
    reject deb_members "$tmp/deb/$d.deb" || return 1
  done
}

# Two trees as the leg sees them: the package and the image's files.
trees() {
  rm -rf "$tmp/pkg" "$tmp/img"
  for t in pkg img; do
    mkdir -p "$tmp/$t/boot" "$tmp/$t/lib/modules/6.1.0-56-amd64/kernel/fs"
    printf 'kernel\n' > "$tmp/$t/boot/vmlinuz-6.1.0-56-amd64"
    printf 'config\n' > "$tmp/$t/boot/config-6.1.0-56-amd64"
    printf 'ext4\n' > "$tmp/$t/lib/modules/6.1.0-56-amd64/kernel/fs/ext4.ko"
    printf 'zz\n' > "$tmp/$t/lib/modules/6.1.0-56-amd64/kernel/fs/zz.ko"
    ln -s /usr/src/linux "$tmp/$t/lib/modules/6.1.0-56-amd64/build"
  done
  # Generated in the image only.
  printf 'initrd\n' > "$tmp/img/boot/initrd.img-6.1.0-56-amd64"
  printf 'dep\n' > "$tmp/img/lib/modules/6.1.0-56-amd64/modules.dep"
}

kernel_files_compare() {
  trees
  accept compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  has "$out" "5 kernel files of the package equal in the image, 2 extra image files" || return 1
  # The first and the last file of the sorted list.
  trees
  printf 'Config\n' > "$tmp/img/boot/config-6.1.0-56-amd64"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  trees
  printf 'zZ\n' > "$tmp/img/lib/modules/6.1.0-56-amd64/kernel/fs/zz.ko"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  # Missing in the image.
  trees
  rm "$tmp/img/lib/modules/6.1.0-56-amd64/kernel/fs/ext4.ko"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  # A symlink with another target, and a symlink where a file should be.
  trees
  rm "$tmp/img/lib/modules/6.1.0-56-amd64/build"
  ln -s /usr/src/other "$tmp/img/lib/modules/6.1.0-56-amd64/build"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  trees
  rm "$tmp/img/boot/vmlinuz-6.1.0-56-amd64"
  ln -s "$tmp/pkg/boot/vmlinuz-6.1.0-56-amd64" "$tmp/img/boot/vmlinuz-6.1.0-56-amd64"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  # Another file type in the package.
  trees
  mkfifo "$tmp/pkg/boot/fifo"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  # Anything extra that could be what boots: a kernel, a module, or a
  # symlink (depmod walks a linked directory).
  for extra in boot/vmlinuz-zz boot/vmlinuz boot/grub/vmlinuz-6.1.0-56-amd64 \
               lib/modules/6.1.0-56-amd64/updates/a.ko lib/modules/6.1.0-56-amd64/updates/a.ko.xz \
               lib/modules/6.1.0-56-amd64/kernel/fs/b.ko.zst lib/modules/6.1.0-56-amd64/c.ko.gz; do
    trees
    mkdir -p "$(dirname "$tmp/img/$extra")"
    printf 'x\n' > "$tmp/img/$extra"
    reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
    has "$err" "$extra" || return 1
  done
  for link in boot/vmlinuz-link lib/modules/6.1.0-56-amd64/updates; do
    trees
    ln -s /opt/elsewhere "$tmp/img/$link"
    reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
    has "$err" "$link" || return 1
  done
  # A directory that cannot be listed hides what it holds.
  for dir in lib/modules/6.1.0-56-amd64/updates boot/hidden; do
    trees
    mkdir -p "$tmp/img/$dir"
    printf 'x\n' > "$tmp/img/$dir/a.ko"
    chmod 000 "$tmp/img/$dir"
    t compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64
    chmod 700 "$tmp/img/$dir"
    [ "$rc" != 0 ] || fail_msg "an unreadable directory accepted: $dir" || return 1
  done
  # Generated files beside them are fine, also with a module-like name.
  trees
  printf 'x\n' > "$tmp/img/lib/modules/6.1.0-56-amd64/modules.builtin.ko_names"
  printf 'x\n' > "$tmp/img/boot/grub.cfg"
  accept compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  # No vmlinuz or no module in the package.
  trees
  rm "$tmp/pkg/boot/vmlinuz-6.1.0-56-amd64"
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64 || return 1
  trees
  rm "$tmp/pkg/lib/modules/6.1.0-56-amd64/kernel/fs/"*.ko
  reject compare_trees "$tmp/pkg" "$tmp/img" 6.1.0-56-amd64
}

root_partition() {
  accept root_partition "$fx/sfdisk-debian.json" x86_64 || return 1
  [ "$(cat "$out")" = 134217728 ] || fail_msg "offset $(cat "$out"), want 262144 x 512" || return 1
  accept root_partition "$fx/sfdisk-lowercase.json" x86_64 || return 1
  reject root_partition "$fx/sfdisk-debian.json" arm64 || return 1
  reject root_partition "$fx/sfdisk-two-roots.json" x86_64 || return 1
  reject root_partition "$fx/sfdisk-no-sectorsize.json" x86_64 || return 1
  reject root_partition "$fx/sfdisk-debian.json" riscv64
}

# verify-kernel as a whole: a throwaway key signs a small archive, curl,
# qemu-img, sfdisk and debugfs are stubs over it, gpg, gpgv, ar and tar are
# real. Each broken input must be refused by its own check.
archive() {
  gpg_key || fail_msg "cannot make a test key" || return 1
  a="$tmp/archive"
  mkdir -p "$a/deb" "$a/urls" "$tmp/vk"
  : > "$tmp/vk/image.qcow2"
  trees
  : > "$a/deb/empty"
  (cd "$a/deb" && printf '2.0\n' > debian-binary && tar -cJf control.tar.xz empty &&
    tar -cJf data.tar.xz -C "$tmp/pkg" ./boot ./lib && ar rc kernel.deb debian-binary control.tar.xz data.tar.xz) || return 1
  cp "$a/deb/kernel.deb" "$a/urls/p_1_amd64.deb"
  sum() { sha256sum < "$1" | cut -d' ' -f1; }
  size() { wc -c < "$1" | tr -d ' '; }
  printf 'Package: linux-image-x\nVersion: 1\nFilename: pool/main/p_1_amd64.deb\nSize: %s\nSHA256: %s\n' \
    "$(size "$a/urls/p_1_amd64.deb")" "$(sum "$a/urls/p_1_amd64.deb")" > "$a/Packages"
  xz -c "$a/Packages" > "$a/urls/Packages.xz"
  printf 'Suite: s\nSHA256:\n %s %s main/binary-amd64/Packages.xz\n' \
    "$(sum "$a/urls/Packages.xz")" "$(size "$a/urls/Packages.xz")" > "$a/Release"
  rm -f "$a/urls/InRelease"
  clearsign "$a/Release" "$a/urls/InRelease" || return 1
  # curl writes the file that -o names from the URL's last component.
  # shellcheck disable=SC2016 # the stub's own variables
  fake curl 'while [ "$#" -gt 1 ]; do [ "$1" != -o ] || o=$2; shift; done; cp "'"$a"'/urls/${1##*/}" "$o"'
  # shellcheck disable=SC2016 # as above
  fake qemu-img 'for o; do :; done; : > "$o"'
  fake sfdisk "cat '$fx/sfdisk-debian.json'"
  # debugfs -R "rdump <path> <destination>" <image>: copies out of the
  # fake image's tree.
  # shellcheck disable=SC2016 # as above
  fake debugfs 'set -- $2; cp -a "'"$tmp"'/img$2" "$3/"'
}

vk() {
  run env PATH="$fakes:$PATH" FLOOR_WORK="$tmp/vk" FLOOR_ARCH=x86_64 FLOOR_KERNEL_RELEASE=6.1.0-56-amd64 \
    FLOOR_KERNEL_PACKAGE=linux-image-x FLOOR_KERNEL_VERSION=1 FLOOR_KERNEL_ARCHIVE=debian-security \
    FLOOR_KERNEL_SUITE=s FLOOR_KERNEL_SNAPSHOT=20260101T000000Z FLOOR_ARCHIVE_KEY="${1:-$key}" \
    FLOOR_ARCHIVE_KEY_FILE="$tmp/key.asc" sh "$vm" verify-kernel
}

verify_kernel_end_to_end() {
  archive || return 1
  vk
  want_rc 0 || return 1
  has "$out" "kernel files of the package equal in the image" || return 1
  # The committed key is not the pinned one: nothing is fetched.
  rm -f "$fakes/calls"
  vk 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0
  want_rc 2 || return 1
  has "$err" "primary key $key" || return 1
  [ ! -e "$fakes/calls" ] || fail_msg "fetched before the key was checked: $(cat "$fakes/calls")" || return 1
  # A changed signed line; everything after it would still fit.
  sed 's/^Suite: s$/Suite: t/' "$a/urls/InRelease" > "$a/bad"
  cp "$a/bad" "$a/urls/InRelease"
  vk
  want_rc 2 || return 1
  has "$err" "is not signed by the pinned key" || return 1
  # An index that is not the signed one, with the right stanza in it.
  archive || return 1
  { cat "$a/Packages"; printf '\nPackage: other\nVersion: 1\n'; } | xz -c > "$a/urls/Packages.xz"
  vk
  want_rc 2 || return 1
  has "$err" "does not match the signed Release" || return 1
  # Another package with the same kernel files.
  archive || return 1
  printf 'more\n' > "$a/deb/empty"
  (cd "$a/deb" && tar -cJf control.tar.xz empty && ar rc other.deb debian-binary control.tar.xz data.tar.xz) || return 1
  cp "$a/deb/other.deb" "$a/urls/p_1_amd64.deb"
  vk
  want_rc 2 || return 1
  has "$err" "does not match its Packages stanza" || return 1
  # An image with another kernel.
  archive || return 1
  printf 'Kernel\n' > "$tmp/img/boot/vmlinuz-6.1.0-56-amd64"
  vk
  want_rc 2 || return 1
  has "$err" "the image's kernel is not the signed package's"
}

# --- SSH, paths, seed, boot --------------------------------------------------------

remote_value_charset() {
  for v in syslog,shmget-hugetlb,nosys-statmount cgroup-not-delegated /home/runner/t/debug/x-1a 6.1 ''; do
    accept remote_value_ok "$v" || return 1
  done
  for v in 'a b' 'a$b' 'a;b' "a'b" 'a"b' 'a
b' "nosys-setxattr$(printf '\320\265')t" 'a:b' 'a*b' 'a~b'; do
    reject remote_value_ok "$v" || return 1
  done
  # Through `run`: refused before any connection.
  mkdir -p "$tmp/r"
  fake ssh
  for a in 'FLOOR_HOST_GAPS=syslog shmget-hugetlb' 'FLOOR_HOST_GAPS=$(id)' 'floor_x=1' 'FLOOR_X' \
           "FLOOR_HOST_GAPS=nosys-s$(printf '\320\265')txattrat"; do
    run env PATH="$fakes:$PATH" FLOOR_WORK="$tmp/r" sh "$vm" run tests "$a"
    want_rc 2 || return 1
  done
  run env PATH="$fakes:$PATH" FLOOR_WORK="$tmp/r" sh "$vm" run bogus
  want_rc 2 || return 1
  [ ! -e "$fakes/calls" ] || fail_msg "ssh ran: $(cat "$fakes/calls")" || return 1
  # A clean value reaches ssh as one remote command, and its exit code
  # comes back.
  fake ssh 'exit 7'
  run env PATH="$fakes:$PATH" FLOOR_WORK="$tmp/r" sh "$vm" run tests FLOOR_HOST_GAPS=syslog,nosys-statmount
  want_rc 7 || return 1
  has "$fakes/calls" "runner@127.0.0.1 env FLOOR_HOST_GAPS=syslog,nosys-statmount sh /home/runner/floor/floor-guest.sh tests"
}

work_dir_charset() {
  mkdir -p "$tmp/wd"
  (cd "$tmp/wd" && sh "$vm" _t work_dir rel/work > "$out" 2> "$err") || fail_msg "relative refused: $(cat "$err")" || return 1
  [ "$(cat "$out")" = "$(cd "$tmp/wd" && pwd -P)/rel/work" ] || fail_msg "not resolved: $(cat "$out")" || return 1
  for bad in "$tmp/a b" "$tmp/a,b" "~/work" "$tmp/a*b" "$tmp/caf$(printf '\303\251')" / ''; do
    reject work_dir "$bad" || return 1
  done
  # A clean name that resolves to an unclean path.
  mkdir -p "$tmp/x y"
  ln -s "$tmp/x y" "$tmp/clean"
  reject work_dir "$tmp/clean" || return 1
  run env FLOOR_WORK="$tmp/a,b" sh "$vm" stop
  want_rc 2
}

seed_user_data() {
  printf 'PRIVATE-KEY-LINE-1\nPRIVATE-KEY-LINE-2\n' > "$tmp/host_key"
  accept render_user_data 'ssh-ed25519 AAAAclient floor-client' "$tmp/host_key" 'ssh-ed25519 AAAAhost floor-host' bridge,tls || return 1
  head -n1 "$out" | grep -qx '#cloud-config' || fail_msg "no #cloud-config header" || return 1
  if grep -qE '^ *groups:' "$out"; then fail_msg "a groups key"; return 1; fi
  for line in 'package_update: false' 'package_upgrade: false' 'ssh_pwauth: false' 'ssh_deletekeys: true' \
              'ssh_genkeytypes: []' '    PRIVATE-KEY-LINE-1' '    PRIVATE-KEY-LINE-2' \
              '  ed25519_public: ssh-ed25519 AAAAhost floor-host' '      - ssh-ed25519 AAAAclient floor-client' \
              '  - [modprobe, bridge]' '  - [modprobe, tls]' '  - name: runner'; do
    grep -qxF -- "$line" "$out" || fail_msg "user-data lacks the line: $line" || return 1
  done
  grep -qF 'apt-daily.timer, apt-daily-upgrade.timer, unattended-upgrades.service' "$out" ||
    fail_msg "the timers are not masked"
}

boot_bound() {
  # A fake ssh that answers on try $FAKE_UP; sleep is a no-op; the pid file
  # names this shell, which runs.
  mkdir -p "$tmp/boot"
  pin=$(image_file)
  cp "$tmp/image.qcow2" "$tmp/boot/image.qcow2"
  : > "$tmp/boot/seed.iso"
  fake sleep
  fake qemu-img
  cat > "$fakes/ssh" << EOF
#!/bin/sh
echo "\$*" >> "$tmp/boot/ssh.args"
n=\$(cat "$tmp/boot/tries" 2>/dev/null || echo 0)
n=\$((n + 1))
echo "\$n" > "$tmp/boot/tries"
case "\$*" in
  *" uname -r") echo 6.1.0-56-amd64; exit 0 ;;
esac
[ "\$n" -ge "\$FAKE_UP" ]
EOF
  chmod +x "$fakes/ssh"
  # The fake QEMU writes its own pid and exits; point the pid file at this
  # long-lived shell instead, as -daemonize leaves QEMU running.
  fake qemu-system-x86_64 "echo $$ > \"$tmp/boot/qemu.pid\""
  boot() {
    rm -f "$tmp/boot/tries"
    run env PATH="$fakes:$PATH" FAKE_UP="$1" FLOOR_KVM=/dev/null FLOOR_WORK="$tmp/boot" FLOOR_ARCH=x86_64 \
      FLOOR_IMAGE_SHA512="$pin" FLOOR_KERNEL_RELEASE=6.1.0-56-amd64 sh "$vm" boot
  }
  boot 260
  want_rc 0 || return 1
  has "$out" "SSH up after 260 tries" || return 1
  has "$out" "the guest runs 6.1.0-56-amd64" || return 1
  # KVM only, no network but the forward on loopback, the pinned host key.
  grep '^qemu-system-x86_64 ' "$fakes/calls" > "$tmp/qemu.args"
  for arg in 'accel=kvm ' 'restrict=on,' 'hostfwd=tcp:127.0.0.1:2222-:22 ' '-cpu host '; do
    has "$tmp/qemu.args" "$arg" || return 1
  done
  hasnt "$tmp/qemu.args" tcg || return 1
  has "$tmp/boot/ssh.args" '-o StrictHostKeyChecking=yes ' || return 1
  hasnt "$tmp/boot/ssh.args" 'StrictHostKeyChecking=no' || return 1
  boot 261
  want_rc 1 || return 1
  has "$err" "no SSH after 260 tries" || return 1
  [ "$(cat "$tmp/boot/tries")" = 260 ] || fail_msg "$(cat "$tmp/boot/tries") tries, want 260" || return 1
  # Another kernel is refused.
  sed -i 's/echo 6.1.0-56-amd64/echo 6.1.0-56-cloud-amd64/' "$fakes/ssh"
  boot 1
  want_rc 2 || return 1
  has "$err" "want 6.1.0-56-amd64" || return 1
  # The same bound in seconds: every reading of this clock is 10 s after the
  # one before. The wait's 26th failed try reads 260 s after its start.
  printf '#!/bin/sh\nn=$(cat "%s")\nn=$((n + 10))\necho "$n" > "%s"\necho "$n"\n' "$tmp/boot/clock" "$tmp/boot/clock" > "$fakes/date"
  chmod +x "$fakes/date"
  sed -i 's/echo 6.1.0-56-cloud-amd64/echo 6.1.0-56-amd64/' "$fakes/ssh"
  echo 0 > "$tmp/boot/clock"
  boot 26
  want_rc 0 || return 1
  echo 0 > "$tmp/boot/clock"
  boot 27
  want_rc 1 || return 1
  has "$err" "no SSH after 26 tries and 260 s"
}

no_kvm_refuses() {
  mkdir -p "$tmp/k"
  pin=$(image_file)
  cp "$tmp/image.qcow2" "$tmp/k/image.qcow2"
  : > "$tmp/k/seed.iso"
  fake qemu-img
  fake qemu-system-x86_64
  # Never the network or a wait, should the check be gone.
  fake ssh "exit 255"
  fake sleep
  for dev in "$tmp/k/missing" "$tmp/k/seed.iso"; do
    run env PATH="$fakes:$PATH" FLOOR_KVM="$dev" FLOOR_WORK="$tmp/k" FLOOR_ARCH=x86_64 \
      FLOOR_IMAGE_SHA512="$pin" FLOOR_KERNEL_RELEASE=6.1.0-56-amd64 sh "$vm" boot
    want_rc 2 || return 1
    has "$err" "no KVM" || return 1
  done
  if grep -q "^qemu" "$fakes/calls" 2> /dev/null; then fail_msg "QEMU tools ran: $(cat "$fakes/calls")"; fi
}

# --- bpfilter (guest side) -----------------------------------------------------------

bpfilter_state() {
  printf '# CONFIG_BPFILTER is not set\nCONFIG_TLS=m\n' > "$tmp/config"
  printf 'kernel/fs/ext4/ext4.ko: kernel/fs/jbd2/jbd2.ko\n\r\nkernel/net/tls/tls.ko:\r\n\n' > "$tmp/dep"
  printf 'kernel/net/ipv4/tcp_cubic.ko\n' > "$tmp/builtin"
  g bpfilter_absent "$tmp/config" "$tmp/dep" "$tmp/builtin" 0
  want_rc 0 || return 1
  g bpfilter_absent "$tmp/config" "$tmp/dep" "$tmp/builtin" 1
  [ "$rc" != 0 ] || fail_msg "/sys/module/bpfilter accepted" || return 1
  for c in 'CONFIG_BPFILTER=y\n' '# CONFIG_BPFILTER is not set\nCONFIG_BPFILTER_UMH=m\n' '' '#  CONFIG_BPFILTER is not set\n'; do
    # shellcheck disable=SC2059 # the fixtures are format strings
    printf "$c" > "$tmp/config.bad"
    g bpfilter_absent "$tmp/config.bad" "$tmp/dep" "$tmp/builtin" 0
    [ "$rc" != 0 ] || fail_msg "config accepted: $c" || return 1
  done
  for line in 'kernel/net/bpfilter/bpfilter.ko:' 'kernel/net/bpfilter/bpfilter.ko.xz:' \
              'kernel/net/bpfilter/bpfilter.ko.zst: kernel/x.ko' 'kernel/net/bpfilter/bpfilter.ko.gz:' \
              'updates/dkms/bpfilter.ko:' 'kernel/net/bpfilter/bpfilter.ko:\r' 'bpfilter.ko'; do
    # shellcheck disable=SC2059 # the fixtures are format strings
    printf "kernel/fs/ext4/ext4.ko:\n$line\n" > "$tmp/dep.bad"
    g names_bpfilter "$tmp/dep.bad"
    [ "$rc" = 0 ] || fail_msg "not seen as bpfilter: $line" || return 1
    g bpfilter_absent "$tmp/config" "$tmp/dep.bad" "$tmp/builtin" 0
    [ "$rc" != 0 ] || fail_msg "modules.dep with bpfilter accepted: $line" || return 1
    g bpfilter_absent "$tmp/config" "$tmp/dep" "$tmp/dep.bad" 0
    [ "$rc" != 0 ] || fail_msg "modules.builtin with bpfilter accepted: $line" || return 1
  done
  for line in 'kernel/net/bpfilter/bpfilter_umh.ko:' 'kernel/net/xbpfilter.ko:' 'kernel/net/bpfilter.ko.bak:' \
              'net/bpfilter/other.ko:'; do
    printf '%s\n' "$line" > "$tmp/dep.ok"
    g names_bpfilter "$tmp/dep.ok"
    [ "$rc" != 0 ] || fail_msg "seen as bpfilter: $line" || return 1
  done
  # A module list that is missing or empty shows nothing.
  : > "$tmp/empty"
  for f in "$tmp/empty" "$tmp/no-such-list"; do
    g bpfilter_absent "$tmp/config" "$f" "$tmp/builtin" 0
    [ "$rc" != 0 ] || fail_msg "modules.dep accepted: $f" || return 1
    g bpfilter_absent "$tmp/config" "$tmp/dep" "$f" 0
    [ "$rc" != 0 ] || fail_msg "modules.builtin accepted: $f" || return 1
  done
  # Only `absent` is accepted, before anything runs.
  run env FLOOR_EXES=/bin/true,/bin/sh,/bin/ls,/bin/cat FLOOR_BPFILTER=present sh "$guest" bpfilter-check
  want_rc 2 || return 1
  has "$err" "FLOOR_BPFILTER must be absent"
}

# The `bpfilter-check` step over a fake root: every result reaches its exit.
bpfilter_check_end_to_end() {
  b="$tmp/bf"
  fresh() {
    mkdir -p "$b/root/boot" "$b/root/lib/modules/6.1-x" "$b/root/sys/module"
    [ ! -d "$b/root/sys/module/bpfilter" ] || rmdir "$b/root/sys/module/bpfilter"
    printf '# CONFIG_BPFILTER is not set\n' > "$b/root/boot/config-6.1-x"
    printf 'kernel/net/tls/tls.ko:\n' > "$b/root/lib/modules/6.1-x/modules.dep"
    printf 'kernel/net/ipv4/tcp_cubic.ko\n' > "$b/root/lib/modules/6.1-x/modules.builtin"
    printf '#!/bin/sh\necho "BONELI_PROBE errno=95"\n' > "$b/integ"
    chmod +x "$b/integ"
    fake uname 'echo 6.1-x'
    fake sudo 'echo "[    0.0] Linux version 6.1-x"'
  }
  bf() {
    run env PATH="$fakes:$PATH" FLOOR_ROOT="$b/root" FLOOR_EXES="/bin/true,$b/integ,/bin/sh,/bin/ls" FLOOR_BPFILTER=absent \
      sh "$guest" bpfilter-check
  }
  fresh
  bf
  want_rc 0 || return 1
  has "$out" "bpfilter absent: config, module lists" || return 1
  refused() {
    bf
    [ "$rc" = 2 ] || fail_msg "$1: exit $rc" || return 1
    has "$err" "$2"
  }
  fresh
  printf 'CONFIG_BPFILTER=y\n' > "$b/root/boot/config-6.1-x"
  refused config "the kernel has bpfilter" || return 1
  fresh
  mkdir "$b/root/sys/module/bpfilter"
  refused "module before" "the kernel has bpfilter" || return 1
  fresh
  printf '#!/bin/sh\necho "BONELI_PROBE errno=0"\n' > "$b/integ"
  refused call "did not give EOPNOTSUPP" || return 1
  fresh
  printf '#!/bin/sh\nmkdir "%s"\necho "BONELI_PROBE errno=95"\n' "$b/root/sys/module/bpfilter" > "$b/integ"
  refused "module after" "appeared after the call" || return 1
  fresh
  fake sudo 'echo "[    1.0] bpfilter: Loaded bpfilter_umh pid 7"'
  refused dmesg "dmesg names bpfilter" || return 1
  fresh
  fake sudo 'exit 1'
  refused "no dmesg" "dmesg cannot be read" || return 1
  fresh
  fake sudo 'exit 0'
  refused "empty dmesg" "dmesg is empty"
}

bpfilter_call_errno() {
  printf 'running 1 test\nBONELI_PROBE errno=95\n' > "$tmp/call"
  g bpfilter_call_ok "$tmp/call"
  want_rc 0 || return 1
  printf 'running 1 testBONELI_PROBE errno=95\n' > "$tmp/call"
  g bpfilter_call_ok "$tmp/call"
  want_rc 0 || return 1
  for v in 0 92 950 -1 9; do
    printf 'BONELI_PROBE errno=%s\n' "$v" > "$tmp/call"
    g bpfilter_call_ok "$tmp/call"
    [ "$rc" != 0 ] || fail_msg "errno $v accepted" || return 1
  done
  printf 'BONELI_PROBE errno=95\nBONELI_PROBE errno=95\n' > "$tmp/call"
  g bpfilter_call_ok "$tmp/call"
  [ "$rc" != 0 ] || fail_msg "two answers accepted" || return 1
  : > "$tmp/call"
  g bpfilter_call_ok "$tmp/call"
  [ "$rc" != 0 ] || fail_msg "no answer accepted"
}

check four_test_executables
check shim_binary_recorded
check test_count_parse
check both_records_exit_codes
check unprepared_runs_exactly_one_test
check modules_are_loaded
check host_tests_end_to_end
check prepare_runs_step_4
check features_end_to_end
check stacked_features
check stacked_step
check glibc_version_order
check glibc_too_new_refused
check pin_format
check pin_match
check pin_mismatch_refuses_before_boot
check image_source
check kernel_release_exact
check inrelease_status
check inrelease_signed_text_only
check inrelease_index_hash
check packages_stanza
check deb_members
check kernel_files_compare
check verify_kernel_end_to_end
check root_partition
check remote_value_charset
check work_dir_charset
check seed_user_data
check boot_bound
check no_kvm_refuses
check bpfilter_state
check bpfilter_check_end_to_end
check bpfilter_call_errno

# -----------------------------------------------------------------------------

total=$((passed + failed))
if [ "$failed" -ne 0 ]; then
  printf 'FAIL: test-floor: %d of %d cases failed\n' "$failed" "$total"
  exit 1
fi
printf 'OK: test-floor: %d cases passed\n' "$total"
