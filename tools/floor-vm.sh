#!/bin/sh
# The runner side of the kernel-floor leg (#144, ADR-045): fetches the
# Debian cloud image and checks it against its pin, checks the image's
# kernel against Debian's signed archive without booting it, seeds and
# boots the image under QEMU with KVM, copies the test executables of
# boneli-sys, boneli-sandbox-linux and boneli-shim and the static shim in
# and runs tools/floor-guest.sh there over SSH.
# .github/workflows/floor.yml runs it; it runs the same way on any x86_64
# host with KVM. Usage:
#
#   tools/floor-vm.sh fetch                  image -> $FLOOR_WORK/image.qcow2, pin checked
#   tools/floor-vm.sh verify-kernel          the image's kernel files against the archive
#   tools/floor-vm.sh executables <json>     the four test executables from cargo's JSON
#   tools/floor-vm.sh shim <path>            the static shim the shim's host tests run
#   tools/floor-vm.sh glibc-check            their glibc needs against $FLOOR_GUEST_GLIBC
#   tools/floor-vm.sh count                  their ignored (host) tests, for the guest check
#   tools/floor-vm.sh seed                   keys, cloud-init seed ISO, pinned host key
#   tools/floor-vm.sh boot                   QEMU with KVM, wait for SSH, check `uname -r`
#   tools/floor-vm.sh copy <target-dir>      executables, shim and guest scripts into the guest
#   tools/floor-vm.sh run <step> [NAME=value...]   a floor-guest.sh step in the guest
#                                            (features, unprepared, prepare, stacked,
#                                            tests, bpfilter-check)
#   tools/floor-vm.sh logs                   serial log tail, guest journal and dmesg
#   tools/floor-vm.sh stop                   stop the VM
#
# Inputs come from the environment and are checked before use:
# FLOOR_WORK (work directory), FLOOR_ARCH (x86_64), FLOOR_IMAGE (https URL
# or local file), FLOOR_IMAGE_SHA512, FLOOR_KERNEL_RELEASE,
# FLOOR_KERNEL_PACKAGE, FLOOR_KERNEL_VERSION, FLOOR_KERNEL_ARCHIVE,
# FLOOR_KERNEL_SUITE, FLOOR_KERNEL_SNAPSHOT, FLOOR_ARCHIVE_KEY (primary
# fingerprint of tools/floor/debian-security-archive-12.asc),
# FLOOR_GUEST_GLIBC and FLOOR_MODULES. Exits 2 on an input it refuses or a
# check that fails (pin, signature, digest, glibc, kernel release), 1 when
# something does not work (a fetch, QEMU, SSH), and with the guest's exit
# code for `run`. POSIX sh, dash-safe.
set -eu
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
# The KVM device (a variable for tools/test-floor.sh only), the SSH port
# forwarded to the guest, and the SSH wait: 260 tries a second apart
# and 260 s, whichever ends first (ADR-045, numbers table).
kvm=${FLOOR_KVM:-/dev/kvm}
port=2222
boot_tries=260

die() {
  echo "floor-vm: $*" >&2
  exit 1
}

refuse() {
  echo "floor-vm: $*" >&2
  exit 2
}

# Fails unless the variable named $1 is set and not empty.
need() {
  eval "need_v=\${$1-}"
  [ -n "$need_v" ] || refuse "$1 is not set"
}

# --- checks on values (pure; tools/test-floor.sh calls them through `_t`) ----

# Exactly 128 lowercase hex digits.
pin_ok() {
  case $1 in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 128 ]
}

# Exactly 40 uppercase hex digits (an OpenPGP v4 fingerprint).
fpr_ok() {
  case $1 in
    *[!0-9A-F]*) return 1 ;;
  esac
  [ "${#1}" -eq 40 ]
}

# Prints the source to fetch: an https:// URL as it is, or an existing local
# file as its resolved path. Every other scheme is refused.
image_source() {
  case $1 in
    https://*)
      case ${1#https://} in
        '' | *[!A-Za-z0-9._~/:-]*) return 1 ;;
      esac
      printf '%s\n' "$1"
      ;;
    *://* | file:* | http:* | '') return 1 ;;
    *)
      [ -f "$1" ] || return 1
      realpath -e -- "$1"
      ;;
  esac
}

# A value that crosses SSH: ssh joins its arguments into one remote shell
# command, so nothing in it may mean anything to that shell.
remote_value_ok() {
  case $1 in
    *[!A-Za-z0-9._,/-]*) return 1 ;;
  esac
}

# A variable name for the guest's environment.
remote_name_ok() {
  case $1 in
    '' | [!A-Z_]* | *[!A-Z0-9_]*) return 1 ;;
  esac
}

# A path that goes into QEMU's -drive options and the guest: no comma, no
# space, no glob or quote character, no `~`, before and after resolving.
path_ok() {
  case $1 in
    '' | / | *[!A-Za-z0-9._/-]*) return 1 ;;
  esac
}

# Creates the work directory if needed and prints its resolved path.
work_dir() {
  path_ok "$1" || return 1
  mkdir -p -- "$1"
  work_dir_r=$(realpath -e -- "$1") || return 1
  path_ok "$work_dir_r" || return 1
  printf '%s\n' "$work_dir_r"
}

# The file $1 holds exactly the line $2 (`uname -r` with its one newline).
release_exact() {
  printf '%s\n' "$2" | cmp -s - "$1"
}

# Whether version $1 <= $2, numerically per dot-separated component
# (2.4 < 2.34 < 2.36).
version_le() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    na = split(a, x, "."); nb = split(b, y, ".")
    n = na > nb ? na : nb
    for (i = 1; i <= n; i++) {
      p = (i <= na) ? x[i] + 0 : 0; q = (i <= nb) ? y[i] + 0 : 0
      if (p < q) exit 0
      if (p > q) exit 1
    }
    exit 0
  }'
}

# The newest GLIBC_ version that `readelf -V` output $1 needs, weak needs
# included; fails on a GLIBC_ name that is not a version and on none.
glibc_max() {
  awk '
    function newer(a, b,   x, y, na, nb, n, i, p, q) {
      na = split(a, x, "."); nb = split(b, y, ".")
      n = na > nb ? na : nb
      for (i = 1; i <= n; i++) {
        p = (i <= na) ? x[i] + 0 : 0; q = (i <= nb) ? y[i] + 0 : 0
        if (p != q) return p > q
      }
      return 0
    }
    {
      for (i = 1; i < NF; i++) {
        if ($i == "Name:" && $(i + 1) ~ /^GLIBC_/) {
          v = substr($(i + 1), 7)
          if (v !~ /^[0-9]+(\.[0-9]+)*$/) { bad = $(i + 1); exit }
          if (max == "" || newer(v, max)) max = v
        }
      }
    }
    END {
      if (bad != "") { print "not a glibc version: " bad > "/dev/stderr"; exit 1 }
      if (max == "") { print "no GLIBC_ version need" > "/dev/stderr"; exit 1 }
      print max
    }' "$1"
}

# The four executables with host tests from cargo's `--message-format=json`
# output $1, as `<target> <path>` lines in this order: boneli-sys's unit
# tests (boneli_sys) and integration tests (boneli_sys_tests), the unit
# tests of boneli-sandbox-linux (boneli_sandbox_linux), which hold the
# adapter's host tests (ADR-042), and boneli-shim's host tests
# (boneli_shim_tests, ADR-050). boneli-sys's harness-less
# exit_main_thread holds no host test, nor do boneli-shim's unit tests,
# so only boneli_shim_tests of that package is taken; any other test
# executable of the first two packages, or a missing or repeated one, is
# refused.
test_executables() {
  test_executables_list=$(jq -r 'select(.reason == "compiler-artifact" and .profile.test == true
                and .executable != null
                and ((.manifest_path | endswith("/crates/boneli-sys/Cargo.toml"))
                     or (.manifest_path | endswith("/crates/boneli-sandbox-linux/Cargo.toml"))
                     or ((.manifest_path | endswith("/crates/boneli-shim/Cargo.toml"))
                         and .target.name == "boneli_shim_tests"))
                and .target.name != "exit_main_thread")
         | "\(.target.name) \(.executable)"' "$1") || return 1
  test_executables_names=$(printf '%s\n' "$test_executables_list" | cut -d' ' -f1 | sort | tr '\n' ' ')
  if [ "$test_executables_names" != "boneli_sandbox_linux boneli_shim_tests boneli_sys boneli_sys_tests " ]; then
    echo "floor-vm: want the test executables boneli_sys, boneli_sys_tests, boneli_sandbox_linux and boneli_shim_tests, cargo built: ${test_executables_names:-none}" >&2
    return 1
  fi
  for test_executables_name in boneli_sys boneli_sys_tests boneli_sandbox_linux boneli_shim_tests; do
    printf '%s\n' "$test_executables_list" | grep "^$test_executables_name "
  done
}

# Whether gpgv's --status-fd output $1 shows a good signature by the key
# whose primary fingerprint is $2: a VALIDSIG whose last field is that
# fingerprint, and no BADSIG, EXPSIG, EXPKEYSIG or REVKEYSIG. An ERRSIG and
# NO_PUBKEY of another key's signature next to it are fine (Debian signs
# with the previous release's key too). gpgv's exit code is not used.
status_ok() {
  awk -v key="$2" '
    $1 != "[GNUPG:]" { next }
    $2 == "BADSIG" || $2 == "EXPSIG" || $2 == "EXPKEYSIG" || $2 == "REVKEYSIG" { bad = 1 }
    $2 == "VALIDSIG" && NF == 12 && $12 == key { good = 1 }
    END { exit (good && !bad) ? 0 : 1 }' "$1"
}

# The primary fingerprint of the one public key in the armored file $1.
key_fpr() {
  key_fpr_home=$(mktemp -d)
  key_fpr_rc=0
  GNUPGHOME=$key_fpr_home gpg --batch --quiet --show-keys --with-colons -- "$1" \
    > "$key_fpr_home/colons" 2>/dev/null || key_fpr_rc=1
  if [ "$key_fpr_rc" = 0 ]; then
    awk -F: '$1 == "pub" { pubs++; want = 1; next }
             $1 == "fpr" && want { fpr = $10; want = 0 }
             $1 == "sub" { want = 0 }
             END { if (pubs != 1 || fpr == "") exit 1; print fpr }' \
      "$key_fpr_home/colons" || key_fpr_rc=1
  fi
  rm -rf "$key_fpr_home"
  return "$key_fpr_rc"
}

# Verifies the clearsigned file $1 against the keyring $2 with gpgv, for
# the primary fingerprint $3, and writes the signed text, only that, to $4.
signed_text() {
  signed_home=$(mktemp -d)
  rm -f "$4"
  gpgv --homedir "$signed_home" --keyring "$2" --status-fd 3 --output "$4" -- "$1" \
    3> "$4.status" 2> "$4.gpgv" || true
  rm -rf "$signed_home"
  if ! status_ok "$4.status" "$3"; then
    echo "floor-vm: $1 has no good signature by $3:" >&2
    cat "$4.status" >&2
    rm -f "$4"
    return 1
  fi
}

# The SHA-256 and size of the index $2 in the SHA256 section of the signed
# Release text $1, as `<sha256> <size>`: exactly one line.
index_hash() {
  awk -v want="$2" '
    /^[^ ]/ { in256 = ($0 == "SHA256:"); next }
    in256 && NF == 3 && $3 == want { n++; line = $1 " " $2 }
    END {
      if (n != 1) { print "want one SHA256 line for " want ", found " n + 0 > "/dev/stderr"; exit 1 }
      split(line, f, " ")
      if (f[1] !~ /^[0-9a-f]+$/ || length(f[1]) != 64 || f[2] !~ /^[0-9]+$/) { print "malformed line: " line > "/dev/stderr"; exit 1 }
      print line
    }' "$1"
}

# The stanza of package $2 at version $3 in the Packages file $1, as
# `<filename> <sha256> <size>`: exactly one stanza with those exact fields,
# a pool path without `.` or `..` components and a SHA-256 of 64 hex digits.
packages_stanza() {
  awk -v pkg="$2" -v ver="$3" '
    function flush() {
      if (p == pkg && v == ver) { n++; out = f " " s " " z }
      p = v = f = s = z = ""
    }
    { sub(/\r$/, "") }
    /^$/ { flush(); next }
    /^Package: / { p = substr($0, 10) }
    /^Version: / { v = substr($0, 10) }
    /^Filename: / { f = substr($0, 11) }
    /^SHA256: / { s = substr($0, 9) }
    /^Size: / { z = substr($0, 7) }
    END {
      flush()
      if (n != 1) { print "want one stanza of " pkg " " ver ", found " n + 0 > "/dev/stderr"; exit 1 }
      split(out, a, " ")
      if (a[1] !~ /^pool\// || a[1] ~ /[^A-Za-z0-9._+~\/-]/ || a[1] ~ /(^|\/)\.\.?(\/|$)/) { print "bad Filename: " a[1] > "/dev/stderr"; exit 1 }
      if (a[2] !~ /^[0-9a-f]+$/ || length(a[2]) != 64) { print "bad SHA256: " a[2] > "/dev/stderr"; exit 1 }
      if (a[3] !~ /^[0-9]+$/) { print "bad Size: " a[3] > "/dev/stderr"; exit 1 }
      print out
    }' "$1"
}

# Whether the file $1 has SHA-256 $2 and size $3.
digest_ok() {
  [ "$(wc -c < "$1" | tr -d ' ')" = "$3" ] || return 1
  [ "$(sha256sum < "$1" | cut -d' ' -f1)" = "$2" ]
}

# Whether the .deb $1 has exactly the members debian-binary,
# control.tar.xz and data.tar.xz, in that order.
deb_members() {
  deb_members_list=$(ar t "$1") || return 1
  [ "$deb_members_list" = "debian-binary
control.tar.xz
data.tar.xz" ]
}

# The byte offset of the one root partition of architecture $2 in the
# `sfdisk -J` output $1.
root_partition() {
  case $2 in
    x86_64) root_guid=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709 ;;
    arm64) root_guid=B921B045-1DF0-41C3-AF44-4C6F280D3FAE ;;
    *) return 1 ;;
  esac
  jq -er --arg guid "$root_guid" '
    .partitiontable as $t
    | [$t.partitions[] | select((.type | ascii_upcase) == $guid)]
    | if length == 1 and ($t.sectorsize | type) == "number" and (.[0].start | type) == "number"
      then .[0].start * $t.sectorsize else error("want one root partition") end' "$1"
}

# Compares the kernel files of the package tree $1 with the image tree $2
# for release $3: every regular file under boot/ and lib/modules/$3/ of the
# package must be byte-equal in the image, symlinks equal by target. What
# could be loaded instead is refused: an extra vmlinuz*, an extra module
# (*.ko or *.ko.<compression>) and any extra symlink (depmod walks a linked
# directory). Other extra image files (depmod's output, the initramfs, the
# boot loader's) are counted, not compared: they rest on the image's pin.
compare_trees() {
  cmp_list=$(mktemp)
  for sub in boot "lib/modules/$3"; do
    [ -d "$1/$sub" ] || { echo "floor-vm: the package has no ./$sub" >&2; rm -f "$cmp_list"; return 1; }
  done
  # A directory find cannot list would hide its files, so find must not
  # fail; a pipe would lose its exit code.
  for cmp_tree in "$1" "$2"; do
    (cd "$cmp_tree" && find boot "lib/modules/$3" ! -type d -print) > "$cmp_list.raw" || {
      echo "floor-vm: cannot list the kernel files under $cmp_tree" >&2
      rm -f "$cmp_list" "$cmp_list.raw" "$cmp_list.image"
      return 1
    }
    if [ "$cmp_tree" = "$1" ]; then
      sort "$cmp_list.raw" > "$cmp_list"
    else
      sort "$cmp_list.raw" > "$cmp_list.image"
    fi
  done
  cmp_n=0
  cmp_bad=0
  while IFS= read -r p; do
    case $p in
      *[!A-Za-z0-9._+,@=/-]*)
        echo "floor-vm: unexpected file name in the package: $p" >&2
        cmp_bad=$((cmp_bad + 1))
        continue
        ;;
    esac
    if [ -L "$1/$p" ]; then
      if [ ! -L "$2/$p" ] || [ "$(readlink "$1/$p")" != "$(readlink "$2/$p")" ]; then
        echo "floor-vm: symlink differs or is missing in the image: $p" >&2
        cmp_bad=$((cmp_bad + 1))
      fi
    elif [ -f "$1/$p" ]; then
      if [ -L "$2/$p" ] || [ ! -f "$2/$p" ]; then
        echo "floor-vm: missing in the image: $p" >&2
        cmp_bad=$((cmp_bad + 1))
      elif ! cmp -s "$1/$p" "$2/$p"; then
        echo "floor-vm: differs in the image: $p" >&2
        cmp_bad=$((cmp_bad + 1))
      fi
    else
      echo "floor-vm: neither a file nor a symlink in the package: $p" >&2
      cmp_bad=$((cmp_bad + 1))
    fi
    cmp_n=$((cmp_n + 1))
  done < "$cmp_list"
  grep -qx "boot/vmlinuz-$3" "$cmp_list" || { echo "floor-vm: the package has no boot/vmlinuz-$3" >&2; cmp_bad=$((cmp_bad + 1)); }
  grep -qE '\.ko(\.(xz|zst|gz))?$' "$cmp_list" || { echo "floor-vm: the package has no module" >&2; cmp_bad=$((cmp_bad + 1)); }
  comm -13 "$cmp_list" "$cmp_list.image" > "$cmp_list.extra"
  cmp_extra=$(wc -l < "$cmp_list.extra" | tr -d ' ')
  while IFS= read -r p; do
    cmp_kind=""
    case $p in
      boot/*vmlinuz*) case ${p##*/} in vmlinuz*) cmp_kind=kernel ;; esac ;;
    esac
    case ${p##*/} in
      *.ko | *.ko.*) cmp_kind=module ;;
    esac
    [ ! -L "$2/$p" ] || cmp_kind=symlink
    if [ -n "$cmp_kind" ]; then
      echo "floor-vm: extra $cmp_kind in the image: $p" >&2
      cmp_bad=$((cmp_bad + 1))
    fi
  done < "$cmp_list.extra"
  rm -f "$cmp_list" "$cmp_list.raw" "$cmp_list.image" "$cmp_list.extra"
  [ "$cmp_bad" = 0 ] || { echo "floor-vm: $cmp_bad findings over $cmp_n kernel files of the package" >&2; return 1; }
  echo "floor-vm: $cmp_n kernel files of the package equal in the image, $cmp_extra extra image files"
}

# The cloud-init user-data: client public key $1, host private key file
# $2, host public key $3, modules to load $4 (comma-separated). One user,
# `runner`, with sudo and no supplementary groups (ADR-007 D1), no package
# runs, no password login, the host key fixed so SSH can pin it.
render_user_data() {
  printf '#cloud-config\n'
  printf 'users:\n  - name: runner\n    shell: /bin/bash\n    lock_passwd: true\n'
  printf '    sudo: "ALL=(ALL) NOPASSWD:ALL"\n    ssh_authorized_keys:\n      - %s\n' "$1"
  printf 'disable_root: true\nssh_pwauth: false\npackage_update: false\npackage_upgrade: false\n'
  printf 'ssh_deletekeys: true\nssh_genkeytypes: []\nssh_keys:\n  ed25519_private: |\n'
  sed 's/^/    /' "$2"
  printf '  ed25519_public: %s\n' "$3"
  printf 'bootcmd:\n  - [systemctl, mask, --now, apt-daily.timer, apt-daily-upgrade.timer, unattended-upgrades.service]\n'
  printf 'runcmd:\n'
  for m in $(printf '%s\n' "$4" | tr ',' ' '); do
    printf '  - [modprobe, %s]\n' "$m"
  done
}

# --- the VM ------------------------------------------------------------------

vm_ssh() {
  ssh -F /dev/null -p "$port" -i "$work/client_key" \
    -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$work/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=8 \
    -o LogLevel=ERROR runner@127.0.0.1 "$@"
}

serial_tail() {
  if [ -f "$work/serial.log" ]; then
    echo "--- serial log (last 60 lines)" >&2
    tail -n 60 "$work/serial.log" >&2 || true
  fi
}

# Up to $boot_tries tries, one second apart, and as many seconds, while QEMU
# runs. A try can cost several seconds: the forwarded port takes the
# connection before the guest's sshd answers on it.
wait_ssh() {
  i=1
  wait_start=$(date +%s)
  while [ "$i" -le "$boot_tries" ]; do
    if vm_ssh true < /dev/null 2> /dev/null; then
      echo "floor-vm: SSH up after $i tries"
      return 0
    fi
    if ! kill -0 "$(cat "$work/qemu.pid" 2>/dev/null || echo none)" 2> /dev/null; then
      serial_tail
      die "QEMU is not running"
    fi
    waited=$(($(date +%s) - wait_start))
    if [ "$waited" -ge "$boot_tries" ]; then
      serial_tail
      die "no SSH after $i tries and $waited s"
    fi
    sleep 1
    i=$((i + 1))
  done
  serial_tail
  die "no SSH after $boot_tries tries"
}

kvm_check() {
  [ -c "$kvm" ] || refuse "no KVM: $kvm is not a character device (the leg never falls back to TCG)"
  { : <> "$kvm"; } 2> /dev/null || refuse "no KVM: $kvm cannot be opened for reading and writing"
}

pin_check() {
  pin_got=$(sha512sum < "$1" | cut -d' ' -f1)
  [ "$pin_got" = "$FLOOR_IMAGE_SHA512" ] ||
    refuse "$1: SHA-512 $pin_got, the pin says $FLOOR_IMAGE_SHA512"
}

fetch_url() {
  curl --proto =https --proto-redir =https -fsSL --retry 3 --retry-delay 5 \
    --connect-timeout 30 -o "$2" -- "$1" || die "fetching $1 failed"
}

# --- subcommands -----------------------------------------------------------

cmd_fetch() {
  need FLOOR_IMAGE
  need FLOOR_IMAGE_SHA512
  pin_ok "$FLOOR_IMAGE_SHA512" || refuse "FLOOR_IMAGE_SHA512 must be 128 lowercase hex digits"
  src=$(image_source "$FLOOR_IMAGE") || refuse "FLOOR_IMAGE must be an https URL or an existing file: $FLOOR_IMAGE"
  dest=$work/image.qcow2
  rm -f "$dest" "$dest.part"
  case $src in
    https://*) fetch_url "$src" "$dest.part" ;;
    *) cp -- "$src" "$dest.part" ;;
  esac
  pin_check "$dest.part"
  mv -- "$dest.part" "$dest"
  chmod a-w "$dest"
  echo "floor-vm: $src matches its pin ($(wc -c < "$dest" | tr -d ' ') bytes)"
}

cmd_verify_kernel() {
  for v in FLOOR_ARCH FLOOR_KERNEL_RELEASE FLOOR_KERNEL_PACKAGE FLOOR_KERNEL_VERSION \
           FLOOR_KERNEL_ARCHIVE FLOOR_KERNEL_SUITE FLOOR_KERNEL_SNAPSHOT FLOOR_ARCHIVE_KEY; do
    need "$v"
  done
  for v in "$FLOOR_KERNEL_RELEASE" "$FLOOR_KERNEL_PACKAGE" "$FLOOR_KERNEL_VERSION" \
           "$FLOOR_KERNEL_ARCHIVE" "$FLOOR_KERNEL_SUITE" "$FLOOR_KERNEL_SNAPSHOT"; do
    case $v in
      *[!A-Za-z0-9.+~_-]*) refuse "not a plain archive value: $v" ;;
    esac
  done
  fpr_ok "$FLOOR_ARCHIVE_KEY" || refuse "FLOOR_ARCHIVE_KEY must be 40 uppercase hex digits"
  case $FLOOR_ARCH in
    x86_64) debarch=amd64 ;;
    arm64) debarch=arm64 ;;
    *) refuse "FLOOR_ARCH must be x86_64 or arm64" ;;
  esac
  [ -f "$work/image.qcow2" ] || refuse "no $work/image.qcow2: run fetch first"
  keyfile=${FLOOR_ARCHIVE_KEY_FILE:-$root/tools/floor/debian-security-archive-12.asc}
  kv=$work/kernel
  rm -rf "$kv"
  mkdir -p "$kv/gnupg"
  chmod 700 "$kv/gnupg"
  fpr=$(key_fpr "$keyfile") || refuse "$keyfile holds not exactly one public key"
  [ "$fpr" = "$FLOOR_ARCHIVE_KEY" ] || refuse "$keyfile: primary key $fpr, FLOOR_ARCHIVE_KEY says $FLOOR_ARCHIVE_KEY"
  GNUPGHOME=$kv/gnupg gpg --batch --quiet --dearmor < "$keyfile" > "$kv/keyring.gpg"
  base=https://snapshot.debian.org/archive/$FLOOR_KERNEL_ARCHIVE/$FLOOR_KERNEL_SNAPSHOT
  fetch_url "$base/dists/$FLOOR_KERNEL_SUITE/InRelease" "$kv/InRelease"
  signed_text "$kv/InRelease" "$kv/keyring.gpg" "$FLOOR_ARCHIVE_KEY" "$kv/Release" ||
    refuse "InRelease of $FLOOR_KERNEL_SUITE at $FLOOR_KERNEL_SNAPSHOT is not signed by the pinned key"
  index=main/binary-$debarch/Packages.xz
  hs=$(index_hash "$kv/Release" "$index") || refuse "no single SHA256 line for $index"
  fetch_url "$base/dists/$FLOOR_KERNEL_SUITE/$index" "$kv/Packages.xz"
  # shellcheck disable=SC2086 # two fields, checked by index_hash
  digest_ok "$kv/Packages.xz" $hs || refuse "$index does not match the signed Release ($hs)"
  xz -dc < "$kv/Packages.xz" > "$kv/Packages"
  stanza=$(packages_stanza "$kv/Packages" "$FLOOR_KERNEL_PACKAGE" "$FLOOR_KERNEL_VERSION") ||
    refuse "no single stanza of $FLOOR_KERNEL_PACKAGE $FLOOR_KERNEL_VERSION in $index"
  filename=${stanza%% *}
  fetch_url "$base/$filename" "$kv/kernel.deb"
  # shellcheck disable=SC2086 # two fields, checked by packages_stanza
  digest_ok "$kv/kernel.deb" ${stanza#* } || refuse "$filename does not match its Packages stanza"
  deb_members "$kv/kernel.deb" || refuse "$filename: not the members debian-binary, control.tar.xz, data.tar.xz"
  mkdir "$kv/pkg"
  ar p "$kv/kernel.deb" data.tar.xz | tar -xJf - -C "$kv/pkg" --no-same-owner
  echo "floor-vm: $FLOOR_KERNEL_PACKAGE $FLOOR_KERNEL_VERSION from $FLOOR_KERNEL_SUITE at $FLOOR_KERNEL_SNAPSHOT, signed by $FLOOR_ARCHIVE_KEY"
  # The image, read without booting it: raw copy, root partition, debugfs.
  qemu-img convert -O raw "$work/image.qcow2" "$kv/image.raw"
  sfdisk -J "$kv/image.raw" > "$kv/partitions.json"
  offset=$(root_partition "$kv/partitions.json" "$FLOOR_ARCH") || refuse "the image has not exactly one $FLOOR_ARCH root partition"
  mkdir -p "$kv/img/lib/modules"
  # debugfs reports the ownership it cannot set as a non-root user; the
  # comparison below decides.
  debugfs -R "rdump /boot $kv/img" "$kv/image.raw?offset=$offset" > /dev/null 2>&1 || true
  debugfs -R "rdump /lib/modules/$FLOOR_KERNEL_RELEASE $kv/img/lib/modules" "$kv/image.raw?offset=$offset" > /dev/null 2>&1 || true
  rm -f "$kv/image.raw"
  compare_trees "$kv/pkg" "$kv/img" "$FLOOR_KERNEL_RELEASE" || refuse "the image's kernel is not the signed package's"
}

cmd_executables() {
  [ "$#" = 1 ] && [ -f "$1" ] || refuse "usage: executables <cargo-json>"
  exes=$(test_executables "$1") || exit 2
  printf '%s\n' "$exes" | cut -d' ' -f2- > "$work/exes"
  while IFS= read -r exe; do
    [ -x "$exe" ] || refuse "not an executable: $exe"
    remote_value_ok "$exe" || refuse "path must match [A-Za-z0-9._,/-]: $exe"
  done < "$work/exes"
  cat "$work/exes"
}

# The static shim $1 (ADR-050, D8) that the shim's host tests run in the
# guest through BONELI_SHIM_BINARY: an absolute path to an executable file,
# copied in at the same path. It needs no glibc, so glibc-check skips it.
cmd_shim() {
  [ "$#" = 1 ] || refuse "usage: shim <path>"
  case $1 in
    /*) ;;
    *) refuse "the shim must be named by an absolute path: $1" ;;
  esac
  path_ok "$1" || refuse "the shim's path must match [A-Za-z0-9._/-]: $1"
  [ -f "$1" ] && [ -x "$1" ] || refuse "not an executable file: $1"
  printf '%s\n' "$1" > "$work/shim"
  echo "floor-vm: the shim is $1"
}

cmd_glibc_check() {
  need FLOOR_GUEST_GLIBC
  [ -s "$work/exes" ] || refuse "no $work/exes: run executables first"
  while IFS= read -r exe; do
    readelf -V --wide "$exe" > "$work/readelf.txt"
    max=$(glibc_max "$work/readelf.txt") || refuse "$exe: cannot read its glibc needs"
    version_le "$max" "$FLOOR_GUEST_GLIBC" ||
      refuse "$exe needs GLIBC_$max, the guest has $FLOOR_GUEST_GLIBC"
    echo "floor-vm: $exe needs at most GLIBC_$max (guest $FLOOR_GUEST_GLIBC)"
  done < "$work/exes"
}

cmd_count() {
  [ -s "$work/exes" ] || refuse "no $work/exes: run executables first"
  counts=""
  while IFS= read -r exe; do
    "$exe" --list --ignored > "$work/list.txt" < /dev/null || die "$exe --list --ignored failed"
    n=$(grep -c ': test$' "$work/list.txt" || true)
    [ "$n" -gt 0 ] || refuse "$exe lists no ignored test"
    echo "floor-vm: $exe: $n host tests"
    counts=${counts:+$counts,}$n
  done < "$work/exes"
  printf '%s\n' "$counts" > "$work/counts"
}

cmd_seed() {
  need FLOOR_MODULES
  case $FLOOR_MODULES in
    *[!a-z0-9_,-]*) refuse "FLOOR_MODULES must be module names separated by commas" ;;
  esac
  rm -f "$work/client_key" "$work/client_key.pub" "$work/host_key" "$work/host_key.pub"
  ssh-keygen -q -t ed25519 -N '' -C floor-client -f "$work/client_key"
  ssh-keygen -q -t ed25519 -N '' -C floor-host -f "$work/host_key"
  render_user_data "$(cat "$work/client_key.pub")" "$work/host_key" \
    "$(cat "$work/host_key.pub")" "$FLOOR_MODULES" > "$work/user-data"
  printf 'instance-id: floor-%s\nlocal-hostname: floor\n' "$(date +%s)" > "$work/meta-data"
  rm -f "$work/seed.iso"
  (cd "$work" && genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data)
  printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$work/host_key.pub")" > "$work/known_hosts"
  echo "floor-vm: seed written, host key pinned"
}

cmd_boot() {
  need FLOOR_ARCH
  need FLOOR_IMAGE_SHA512
  need FLOOR_KERNEL_RELEASE
  [ "$FLOOR_ARCH" = x86_64 ] || refuse "this script boots x86_64 guests only (ADR-045 D9)"
  kvm_check
  [ -f "$work/image.qcow2" ] || refuse "no $work/image.qcow2: run fetch first"
  [ -f "$work/seed.iso" ] || refuse "no $work/seed.iso: run seed first"
  # Again here: nothing boots from an image that does not match its pin.
  pin_check "$work/image.qcow2"
  rm -f "$work/overlay.qcow2" "$work/serial.log" "$work/qemu.pid"
  qemu-img create -q -f qcow2 -F qcow2 -b "$work/image.qcow2" "$work/overlay.qcow2" 8G
  # 4 vCPUs as the runner has, 8 GiB, KVM only (no TCG fallback), user
  # networking restricted to the SSH forward on loopback (ADR-045 D3).
  qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 4 -m 8G \
    -display none -vga none -serial "file:$work/serial.log" \
    -drive "file=$work/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" \
    -nic "user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" \
    -daemonize -pidfile "$work/qemu.pid" || die "QEMU did not start"
  start=$(date +%s)
  wait_ssh
  echo "floor-vm: SSH after $(($(date +%s) - start)) s"
  vm_ssh uname -r < /dev/null > "$work/uname.txt" || die "uname -r in the guest failed"
  release_exact "$work/uname.txt" "$FLOOR_KERNEL_RELEASE" ||
    refuse "the guest runs $(cat "$work/uname.txt"), want $FLOOR_KERNEL_RELEASE"
  echo "floor-vm: the guest runs $FLOOR_KERNEL_RELEASE"
  # Ready means idle: cloud-init done (the seed's module loads included),
  # the system up (failed units printed), and no job queued.
  vm_ssh 'cloud-init status --wait > /dev/null || { cloud-init status --long; exit 1; }
    state=$(systemctl is-system-running --wait || true)
    echo "floor-vm: guest system $state"
    systemctl --failed --no-legend --no-pager
    case $state in running | degraded) ;; *) exit 1 ;; esac
    jobs=$(systemctl list-jobs --no-legend --no-pager)
    [ -z "$jobs" ] || { echo "$jobs"; exit 1; }' < /dev/null || die "the guest did not settle"
  echo "floor-vm: the guest is idle after $(($(date +%s) - start)) s"
}

cmd_copy() {
  [ "$#" = 1 ] || refuse "usage: copy <target-dir>"
  path_ok "$1" || refuse "the target directory must match [A-Za-z0-9._/-]: $1"
  case $1 in
    /*) ;;
    *) refuse "the target directory must be absolute: $1" ;;
  esac
  target=$1
  [ -s "$work/exes" ] || refuse "no $work/exes: run executables first"
  [ -s "$work/shim" ] || refuse "no $work/shim: run shim first"
  [ -s "$work/host-setup.sh" ] || refuse "no $work/host-setup.sh"
  dirs="$target/tmp"
  rel=""
  while IFS= read -r exe; do
    case $exe in
      "$target"/*) ;;
      *) refuse "$exe is not under $target" ;;
    esac
    remote_value_ok "$exe" || refuse "path must match [A-Za-z0-9._,/-]: $exe"
    dirs="$dirs ${exe%/*}"
    rel="$rel ${exe#/}"
  done <<EOF
$(cat "$work/exes" "$work/shim")
EOF
  # The same absolute paths as on the runner: CARGO_TARGET_TMPDIR is
  # compiled in.
  vm_ssh "sudo mkdir -p $dirs /home/runner/floor && sudo chown -R runner:runner $target /home/runner/floor" < /dev/null ||
    die "preparing the guest's target directory failed"
  # shellcheck disable=SC2086 # paths checked above
  tar -C / -cf - $rel | vm_ssh "tar -C / -xmf -" || die "copying the executables failed"
  bundle=$(mktemp -d)
  cp "$root/tools/floor-guest.sh" "$root/tools/host-features.sh" "$work/host-setup.sh" "$bundle/"
  tar -C "$bundle" -cf - floor-guest.sh host-features.sh host-setup.sh |
    vm_ssh "tar -C /home/runner/floor -xmf -" || die "copying the guest scripts failed"
  rm -rf "$bundle"
  echo "floor-vm: copied$rel and the guest scripts"
}

cmd_run() {
  [ "$#" -ge 1 ] || refuse "usage: run <step> [NAME=value...]"
  step=$1
  shift
  case $step in
    features | unprepared | prepare | stacked | tests | bpfilter-check) ;;
    *) refuse "unknown guest step $step" ;;
  esac
  assign=""
  for a in "$@"; do
    name=${a%%=*}
    [ "$name" != "$a" ] || refuse "not NAME=value: $a"
    remote_name_ok "$name" || refuse "not a variable name: $name"
    remote_value_ok "${a#*=}" || refuse "the value of $name must match [A-Za-z0-9._,/-]"
    assign="$assign $a"
  done
  rc=0
  vm_ssh "env$assign sh /home/runner/floor/floor-guest.sh $step" < /dev/null || rc=$?
  return "$rc"
}

cmd_logs() {
  serial_tail
  if [ -f "$work/client_key" ]; then
    echo "--- guest journal, warnings and worse (last 200 lines)" >&2
    vm_ssh 'journalctl -b -p warning --no-pager | tail -n 200' < /dev/null >&2 || true
    echo "--- guest dmesg (last 200 lines)" >&2
    vm_ssh 'sudo dmesg | tail -n 200' < /dev/null >&2 || true
  fi
}

cmd_stop() {
  [ -f "$work/qemu.pid" ] || { echo "floor-vm: no VM"; return 0; }
  pid=$(cat "$work/qemu.pid")
  case $pid in
    '' | *[!0-9]*) refuse "bad pid file" ;;
  esac
  kill "$pid" 2> /dev/null || true
  i=0
  while kill -0 "$pid" 2> /dev/null && [ "$i" -lt 20 ]; do
    sleep 0.5
    i=$((i + 1))
  done
  kill -9 "$pid" 2> /dev/null || true
  rm -f "$work/qemu.pid"
  echo "floor-vm: VM stopped"
}

[ "$#" -ge 1 ] || refuse "usage: $0 <subcommand> ... (see the header)"
sub=$1
shift

# Pure checks for tools/test-floor.sh, by name.
if [ "$sub" = _t ]; then
  case ${1-} in
    pin_ok | fpr_ok | image_source | remote_value_ok | path_ok | work_dir | release_exact | \
      version_le | glibc_max | test_executables | status_ok | key_fpr | signed_text | \
      index_hash | packages_stanza | digest_ok | deb_members | root_partition | \
      compare_trees | render_user_data) ;;
    *) refuse "no such check: ${1-}" ;;
  esac
  "$@"
  exit
fi

need FLOOR_WORK
work=$(work_dir "$FLOOR_WORK") || refuse "FLOOR_WORK must match [A-Za-z0-9._/-] before and after resolving: $FLOOR_WORK"

case $sub in
  fetch) cmd_fetch "$@" ;;
  verify-kernel) cmd_verify_kernel "$@" ;;
  executables) cmd_executables "$@" ;;
  shim) cmd_shim "$@" ;;
  glibc-check) cmd_glibc_check "$@" ;;
  count) cmd_count "$@" ;;
  seed) cmd_seed "$@" ;;
  boot) cmd_boot "$@" ;;
  copy) cmd_copy "$@" ;;
  run) cmd_run "$@" ;;
  logs) cmd_logs "$@" ;;
  stop) cmd_stop "$@" ;;
  *) refuse "unknown subcommand $sub" ;;
esac
