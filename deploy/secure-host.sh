#!/usr/bin/env bash
# GMshield on roberto-server: SSH accepts the key only, and the server writes no crash dump (security
# report F3 and F9).
#
#   bash deploy/secure-host.sh plan          changes nothing: each step's state, what is in /var/crash
#   sudo bash deploy/secure-host.sh apply    runs every step that is not done yet
#   sudo bash deploy/secure-host.sh status   every step, sshd's effective values, the units, /var/crash
#   sudo bash deploy/secure-host.sh remove   puts back what apply changed
#
# Every step checks first whether it is already done, so a rerun resumes where a failed run stopped and
# changes nothing when all is done. The script never reboots and deletes nothing from /var/crash.
#
# SSH (F3). A drop-in, 00-gmshield.conf, that sshd reads before 50-cloud-init.conf (which allows
# passwords) and before the main file's own `X11Forwarding yes`: sshd keeps the first value it reads.
# Afterwards only roberto signs in, with the key: no password, no root, no X11 forwarding, three tries a
# connection (a client that offers more than three keys before the right one is refused). TCP forwarding
# stays: the Ollama and trial tunnels use it. What apply checks, so that it does not lock you out:
#   - before any step: roberto's ~/.ssh/authorized_keys holds a key that is not limited to one command
#     (command=), and sshd reads its keys from that file (AuthorizedKeysFile);
#   - before sshd loads anything: the configuration (`sshd -t`), the values sshd would use (`sshd -T`),
#     and that no file sshd reads has a Match block, which would override them for the connections it
#     names. If one is wrong, the drop-in goes back as it was and sshd is not reloaded;
#   - sshd is reloaded, never restarted: the open sessions stay. The running sshd is then asked, as a
#     client on 127.0.0.1 that sends no key and tries no password, which sign-in methods it offers: the
#     key alone, or the drop-in goes back and sshd is reloaded again;
#   - a run that stops inside this step (a failed command, Ctrl-C, a dropped session) puts the drop-in
#     back as it exits.
# It does not check the owner and modes of the key file and of the folders above it, nor a from= limit on
# the key: the proof is a second session. Before closing the one that ran apply, open it (ssh
# roberto-server). If it does not open, from the session still open or at the server's console:
# `sudo rm /etc/ssh/sshd_config.d/00-gmshield.conf && sudo systemctl reload ssh` (SSH alone), or
# `sudo bash deploy/secure-host.sh remove` (everything: the SSH drop-in is its first step).
# roberto also leaves the lxd group, which amounts to root (LXD is not installed, only its installer's
# stub). docker and sudo stay. A session that is already open keeps the group until it ends.
#
# Crash dumps (F9). A dump is a copy of memory, the encrypted volume's key included, and /var/crash is on
# the root volume, which is not encrypted. So:
#   - kdump-tools is disabled and stopped, and the crash kernel it loaded is unloaded;
#   - a file in /etc/default/grub.d, read after the package's kdump-tools.cfg, takes crashkernel= out of
#     the next boot's command line (update-grub). The memory reserved for the crash kernel returns at the
#     next reboot. The package stays installed, so remove needs no network;
#   - apport is disabled and stopped. Its stop sets the kernel's pattern to `core` (a file where the
#     process runs), so the same step sets the pattern below at once;
#   - the kernel discards the core dump of every process: kernel.core_pattern pipes it to /bin/false, and
#     fs.suid_dumpable is 0 (a file in /etc/sysctl.d, loaded at once). The pattern is one setting for the
#     whole machine, the containers included, and a pipe ignores a process's core-file limit, so Docker's
#     settings are not touched and no container is recreated.
# Files already in /var/crash are listed by plan, apply and status, and left for you to delete.
#
# remove puts back only what apply changed, the SSH drop-in first (a later step that fails leaves SSH as
# it was before apply): it reads what apply recorded in /var/lib/gmshield/secure-host/ (the two units'
# states, the core settings, whether roberto was in lxd). It also turns the crash dumps back on.
set -euo pipefail
umask 022

# GMSHIELD_ROOT exists for the tests only: every file path below is taken relative to it.
R=${GMSHIELD_ROOT:-}
p() { printf '%s%s' "$R" "$1"; }

SSH_USER=roberto
SSHD_CONFIG=/etc/ssh/sshd_config
DROPIN=/etc/ssh/sshd_config.d/00-gmshield.conf    # sorts before 50-cloud-init.conf
SSH_UNIT=ssh.service
SSH_SOCKET=ssh.socket                             # starts sshd for a connection when it is not running
KEYS_FILE=.ssh/authorized_keys                    # under the user's home: where this script looks for the key
SSH_LINES=(
  "PasswordAuthentication no"
  "KbdInteractiveAuthentication no"
  "PermitRootLogin no"
  "X11Forwarding no"
  "AllowUsers $SSH_USER"
  "MaxAuthTries 3"
)
# What `sshd -T` must show: the lines above and the key login they leave as the only way in, the keyword
# in lower case (sshd_values writes it so, whatever this sshd's own spelling).
SSH_WANT=("pubkeyauthentication yes")
for line in "${SSH_LINES[@]}"; do
  SSH_WANT+=("$(tr '[:upper:]' '[:lower:]' <<<"${line%% *}") ${line#* }")
done
# A line of authorized_keys that holds a key (options may come before the key type).
KEY_RE='^[^#]*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) AAAA'
GROUP=lxd
KDUMP_UNIT=kdump-tools.service
APPORT_UNIT=apport.service
CRASH_LOADED=/sys/kernel/kexec_crash_loaded       # 1 while a crash kernel is loaded
CRASH_SIZE=/sys/kernel/kexec_crash_size           # the bytes reserved for it at boot
GRUB_DROPIN=/etc/default/grub.d/zz-gmshield-no-crashkernel.cfg     # read after kdump-tools.cfg
GRUB_CFG=/boot/grub/grub.cfg                      # what the next boot reads (mode 600: root reads it)
SYSCTL_FILE=/etc/sysctl.d/99-gmshield-no-core-dumps.conf
CORE_PATTERN='|/bin/false'                        # the kernel hands every core dump to a program that reads nothing
CRASH_DIR=/var/crash
STATE=/var/lib/gmshield/secure-host
LOADED=$STATE/ssh-dropin.loaded                   # the drop-in sshd was last reloaded with
KEPT=$STATE/ssh-dropin.before                     # while the SSH step runs: the drop-in as it was
KEPT_NONE=$STATE/ssh-dropin.none                  # while the SSH step runs: there was none
GROUP_REMOVED=$STATE/group-$GROUP.removed         # exists when apply took roberto out of the group
BOOT_CHANGED=$STATE/boot.changed                  # exists when apply changed the next boot's command line
CORE_BEFORE=$STATE/core-settings.before           # the kernel's core settings before apply, as sysctl reads them
TOOLS=(sshd ssh systemctl getent id gpasswd update-grub sysctl)     # and kexec, while a crash kernel is loaded

# This script's own folder, by the shell alone (apply refuses a missing tool by its own step, not here): the
# commands it prints then run from any folder.
HERE=${BASH_SOURCE[0]}
if [[ $HERE == */* ]]; then HERE=${HERE%/*}; else HERE=.; fi
HERE=$(cd "$HERE" && pwd)

CMD=""
case ${1:-} in
  plan|apply|status|remove) CMD=$1 ;;
esac
[ -n "$CMD" ] && [ $# -eq 1 ] || { echo "Usage: $0 {plan|apply|status|remove}" >&2; exit 2; }

CUR=""; CUR_NAME=""; TOTAL=0
die() { echo "    $*" >&2; exit 1; }
is_root() { [ "$(id -u)" -eq 0 ]; }
on_exit() {
  local rc=$?
  trap - EXIT
  # The SSH step did not finish (a failed command, Ctrl-C, a dropped session): the drop-in it wrote was
  # not checked, and sshd would load it the next time it starts.
  if [ "$CMD" = apply ] && { [ -e "$(p "$KEPT")" ] || [ -e "$(p "$KEPT_NONE")" ]; }; then ssh_put_back || true; fi
  if [ "$rc" -ne 0 ] && [ -n "$CUR" ]; then echo "FAILED at step $CUR: $CUR_NAME" >&2; fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

step() {   # step <n> <name> <check> <action>
  CUR=$1; CUR_NAME=$2
  echo "==> $1/$TOTAL $2"
  if $3; then echo "    already done"; return 0; fi
  $4
  $3 || die "the step ran but its check still fails"
}
install_file() {   # install_file <path> <mode>: stdin becomes the file, whole or not at all
  local f; f=$(p "$1")
  mkdir -p "$(dirname "$f")"
  cat > "$f.tmp"; chmod "$2" "$f.tmp"; mv "$f.tmp" "$f"
}
same() { [ "$(cat "$(p "$1")" 2>/dev/null)" = "$2" ]; }      # same <path> <content>

# ---------- what apply writes ----------
dropin_content() {
  echo "# Written by GMshield-pipeline deploy/secure-host.sh (security report F3). Do not edit it here:"
  echo "# change that script and run \`sudo bash deploy/secure-host.sh apply\`."
  echo "# sshd keeps the first value it reads: this file is read before 50-cloud-init.conf and before the"
  echo "# main file's own settings. TCP forwarding stays on: the tunnels to this server use it."
  printf '%s\n' "${SSH_LINES[@]}"
}
grub_content() {   # sourced by update-grub (sh) after kdump-tools.cfg, which adds the option
  cat <<'EOF'
# Written by GMshield-pipeline deploy/secure-host.sh (security report F9). Do not edit it here:
# change that script and run `sudo bash deploy/secure-host.sh apply`.
# kdump-tools.cfg, read before this file, adds crashkernel= to the kernel's command line. This takes it
# out again: no memory is reserved for a crash kernel, so the kernel cannot write a dump of itself.
GRUB_CMDLINE_LINUX_DEFAULT=$(printf '%s\n' "${GRUB_CMDLINE_LINUX_DEFAULT:-}" | sed -E 's/(^|[[:space:]]+)crashkernel=[^[:space:]]*//g; s/^[[:space:]]+//')
GRUB_CMDLINE_LINUX=$(printf '%s\n' "${GRUB_CMDLINE_LINUX:-}" | sed -E 's/(^|[[:space:]]+)crashkernel=[^[:space:]]*//g; s/^[[:space:]]+//')
EOF
}
sysctl_content() {
  echo "# Written by GMshield-pipeline deploy/secure-host.sh (security report F9). Do not edit it here:"
  echo "# change that script and run \`sudo bash deploy/secure-host.sh apply\`."
  echo "# The kernel hands the core dump of every process, a container's included, to a program that reads"
  echo "# nothing: no core file is written anywhere. A setuid program dumps nothing at all."
  echo "kernel.core_pattern=$CORE_PATTERN"
  echo "fs.suid_dumpable=0"
}

# ---------- facts ----------
unit_state() { systemctl "$1" "$2" 2>/dev/null || true; }      # unit_state <is-enabled|is-active> <unit>
unit_off() {   # neither started at boot nor running; a unit that is not installed has nothing to turn off
  case $(unit_state is-enabled "$1") in
    disabled|masked|masked-runtime|not-found) ;;
    *) return 1 ;;
  esac
  case $(unit_state is-active "$1") in
    inactive|failed) ;;
    *) return 1 ;;
  esac
}
crash_loaded() { [ "$(cat "$(p "$CRASH_LOADED")" 2>/dev/null)" = 1 ]; }
reserved_mb() {   # the memory reserved for a crash kernel, in MB; 0 when there is none
  local bytes; bytes=$(cat "$(p "$CRASH_SIZE")" 2>/dev/null) || bytes=0
  case $bytes in
    ''|*[!0-9]*) bytes=0 ;;
  esac
  echo $((bytes / 1048576))
}
setting() { sysctl -n "$1" 2>/dev/null || true; }
groups_of_user() { id -nG "$SSH_USER" 2>/dev/null; }
crash_files() {   # what is in /var/crash, kdump's note of its command and its empty lock left out
  local d; d=$(p "$CRASH_DIR")
  [ -d "$d" ] || return 0
  find "$d" -mindepth 1 -maxdepth 1 ! -name kexec_cmd ! \( -name kdump_lock -empty \) -printf '%f\n' 2>/dev/null | sort
}
key_reason() {   # adds to REASONS when the user has no key that opens a session, or sshd reads its keys elsewhere
  local home file keys read_from
  home=$(getent passwd "$SSH_USER" 2>/dev/null | cut -d: -f6) || true
  if [ -z "$home" ]; then
    REASONS+=("there is no user $SSH_USER on this machine: SSH would accept nobody")
    return 0
  fi
  file=$home/$KEYS_FILE
  # A key limited to one command (command="...") signs in but opens no session: it does not count.
  keys=$(grep -E "$KEY_RE" "$(p "$file")" 2>/dev/null | grep -v 'command=' || true)
  [ -n "$keys" ] ||
    REASONS+=("$SSH_USER has no authorized key ($file is missing, unreadable, or holds no key but ones limited to a command): with passwords off nobody could sign in. Add the workstation's key first (ssh-copy-id)")
  # Root only (sshd -T). A configuration sshd refuses reads as nothing here: step 1 reports it.
  read_from=$(sshd_values 2>/dev/null | sed -n 's/^authorizedkeysfile //p') || true
  [ -n "$read_from" ] || return 0
  case " $read_from " in
    *" $KEYS_FILE "*|*" %h/$KEYS_FILE "*) ;;
    *) REASONS+=("sshd reads the keys from '$read_from' (AuthorizedKeysFile), not from $KEYS_FILE in the user's home: this script checks that file only") ;;
  esac
}
# The values sshd would use, one `keyword value` a line. OpenSSH 10 prints the keyword as the manual spells
# it (PasswordAuthentication), older versions in lower case: it is lowered here. Fails when sshd -T cannot
# run (it needs root, and a configuration it accepts).
sshd_values() {
  local out
  out=$(sshd -T 2>/dev/null) || return 1
  awk '{ word = tolower($1); sub(/^[^ \t]+/, word); print }' <<<"$out"
}
ssh_match_lines() {   # every Match line of the main file and of the drop-ins, as "<file>: <line>"
  local f name
  for f in "$(p "$SSHD_CONFIG")" "$(p "${DROPIN%/*}")"/*.conf; do
    [ -r "$f" ] || continue
    name=${f#"$R"}
    grep -iE '^[[:space:]]*match([[:space:]=]|$)' "$f" | sed "s|^[[:space:]]*|$name: |" || true
  done
}
ssh_wrong() {   # each wanted value sshd would not use, one a line; fails when sshd_values does
  local out want shown others matches
  out=$(sshd_values) || return 1
  for want in "${SSH_WANT[@]}"; do
    [ "${want%% *}" != allowusers ] || continue
    if ! grep -qxF -- "$want" <<<"$out"; then
      shown=$(grep -m 1 -- "^${want%% *} " <<<"$out" || true)
      echo "$want (sshd -T shows: ${shown:-nothing})"
    fi
  done
  # AllowUsers adds up over every file that has one (a user named twice is listed twice): the list must
  # be this user alone.
  others=$(sed -n 's/^allowusers //p' <<<"$out" | tr -s ' ' '\n' | awk '!seen[$0]++' | xargs)
  [ "$others" = "$SSH_USER" ] || echo "allowusers $SSH_USER alone (sshd -T shows: allowusers ${others:-nobody})"
  # `sshd -T` applies no Match block, and a Match block overrides the values above for the connections it
  # names, wherever its file sorts.
  matches=$(ssh_match_lines)
  [ -z "$matches" ] || sed 's/^/no Match block (/; s/$/)/' <<<"$matches"
}
# The sign-in methods the running sshd offers, asked the way a client asks (tests/stack_check.sh asks the
# same): no key is sent, no password tried. Nothing when sshd does not answer.
ssh_offered() {
  local out rc=0
  out=$(ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
          -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=8 -o LogLevel=ERROR \
          "$SSH_USER@127.0.0.1" true 2>&1 </dev/null) || rc=$?
  if [ "$rc" -eq 0 ]; then echo "a session without a key or a password"; return 0; fi
  sed -n 's/.*Permission denied (\(.*\))\..*/\1/p' <<<"$out" | head -n 1 || true
}
ssh_expected() {   # sshd runs, or systemd starts it for a connection: it must answer
  [ "$(unit_state is-active "$SSH_UNIT")" != inactive ] || [ "$(unit_state is-active "$SSH_SOCKET")" = active ]
}
ssh_live_wrong() {   # ssh_live_wrong <offered>: what is wrong with the running sshd's answer; nothing when it is right
  case $1 in
    publickey) ;;
    '') if ssh_expected; then echo "the running sshd does not answer a client on 127.0.0.1:22"; fi ;;
    *) echo "the running sshd offers: $1 (expected publickey alone)" ;;
  esac
}
ssh_reload() {   # reload, never restart: the open sessions stay. Not running: it reads the files when it starts.
  [ "$(unit_state is-active "$SSH_UNIT")" != active ] || systemctl reload "$SSH_UNIT"
}

# ---------- steps of apply ----------
c_ssh() {   # the exact drop-in, loaded by sshd, deciding every value, and the running sshd offering the key alone
  local wrong
  same "$DROPIN" "$(dropin_content)" || return 1
  same "$LOADED" "$(dropin_content)" || return 1
  wrong=$(ssh_wrong) || return 1
  [ -z "$wrong" ] || return 1
  wrong=$(ssh_live_wrong "$(ssh_offered)")
  [ -z "$wrong" ]
}
ssh_keep() {   # once: the drop-in as it is before this step touches it
  [ ! -e "$(p "$KEPT")" ] && [ ! -e "$(p "$KEPT_NONE")" ] || return 0
  if [ -e "$(p "$DROPIN")" ]; then cp -p "$(p "$DROPIN")" "$(p "$KEPT")"; else : > "$(p "$KEPT_NONE")"; fi
}
ssh_put_back() {
  if [ -e "$(p "$KEPT")" ]; then mv "$(p "$KEPT")" "$(p "$DROPIN")"; else rm -f "$(p "$DROPIN")"; fi
  rm -f "$(p "$KEPT_NONE")"
  rmdir "$(p "$STATE")" 2>/dev/null || true       # nothing recorded yet: no empty folder left
  echo "    $DROPIN is back as it was" >&2
}
a_ssh() {
  local wrong offered tries=0
  mkdir -p "$(p "$STATE")"
  ssh_keep
  rm -f "$(p "$LOADED")"
  # sshd reads its files when it starts and when it is reloaded, not for each connection: until the reload
  # below, the running sshd keeps the configuration it has.
  dropin_content | install_file "$DROPIN" 644
  if ! sshd -t; then
    ssh_put_back
    die "sshd -t refuses the configuration with $DROPIN in place (its message is above): sshd was not reloaded"
  fi
  if ! wrong=$(ssh_wrong); then
    ssh_put_back
    die "sshd -T cannot be read: sshd was not reloaded"
  fi
  if [ -n "$wrong" ]; then
    ssh_put_back
    echo "    with $DROPIN in place these do not hold:" >&2
    sed 's/^/      /' <<<"$wrong" >&2
    die "another file decides these values (one that sorts before it in ${DROPIN%/*}, a main file without its Include line first, or a Match block): sshd was not reloaded"
  fi
  if ! ssh_reload; then
    ssh_put_back
    die "$SSH_UNIT did not reload: systemctl status $SSH_UNIT"
  fi
  # A reload that returned is no proof, and the values above are not every way to sign in: the running
  # sshd is asked. Twice more when it is silent: it may take a moment to listen again.
  offered=$(ssh_offered)
  while [ -z "$offered" ] && [ "$tries" -lt 2 ] && ssh_expected; do
    sleep 1
    tries=$((tries + 1))
    offered=$(ssh_offered)
  done
  wrong=$(ssh_live_wrong "$offered")
  if [ -n "$wrong" ]; then
    ssh_put_back
    if ssh_reload; then die "$wrong: sshd was reloaded again, with its files as they were"; fi
    die "$wrong, and $SSH_UNIT did not reload again with its files as they were: systemctl status $SSH_UNIT"
  fi
  cp "$(p "$DROPIN")" "$(p "$LOADED")"
  rm -f "$(p "$KEPT")" "$(p "$KEPT_NONE")"
}

c_group() {
  local g; g=$(groups_of_user) || return 1
  case " $g " in
    *" $GROUP "*) return 1 ;;
  esac
}
a_group() {
  mkdir -p "$(p "$STATE")"
  : > "$(p "$GROUP_REMOVED")"
  gpasswd -d "$SSH_USER" "$GROUP"
  echo "    a session that is already open keeps the group until it ends"
}

unit_keep() {   # once: whether the unit was enabled and running before apply, for remove
  local f; f=$(p "$STATE/$1.before")
  [ ! -e "$f" ] || return 0
  mkdir -p "$(p "$STATE")"
  printf '%s %s\n' "$(unit_state is-enabled "$1")" "$(unit_state is-active "$1")" > "$f"
}
unit_turn_off() {
  unit_keep "$1"
  [ "$(unit_state is-enabled "$1")" != not-found ] || return 0      # not installed: nothing to disable or stop
  systemctl disable "$1"
  systemctl stop "$1"
}

c_kdump() { unit_off "$KDUMP_UNIT" && ! crash_loaded; }
a_kdump() {
  unit_turn_off "$KDUMP_UNIT"
  # The unit's stop unloads the crash kernel. This is for a unit that was not running, or a stop that left it.
  if crash_loaded; then kexec -p -u || kexec -s -p -u; fi
}

c_boot() {
  local cfg
  same "$GRUB_DROPIN" "$(grub_content)" || return 1
  cfg=$(cat "$(p "$GRUB_CFG")" 2>/dev/null) || return 1
  ! grep -q "crashkernel=" <<<"$cfg"
}
a_boot() {
  mkdir -p "$(p "$STATE")"
  : > "$(p "$BOOT_CHANGED")"
  grub_content | install_file "$GRUB_DROPIN" 644
  update-grub
}

core_keep() {   # once: the kernel's core settings before apply. Stopping apport resets them, so it comes first.
  local f pattern dumpable
  f=$(p "$CORE_BEFORE")
  [ ! -e "$f" ] || return 0
  pattern=$(sysctl -n kernel.core_pattern)         # read first: a failure here stops the step, and nothing is recorded
  dumpable=$(sysctl -n fs.suid_dumpable)
  [ -n "$pattern" ] && [ -n "$dumpable" ] || die "cannot read the kernel's core settings (sysctl -n): nothing was changed"
  mkdir -p "$(p "$STATE")"
  printf 'kernel.core_pattern=%s\nfs.suid_dumpable=%s\n' "$pattern" "$dumpable" > "$f.tmp"
  mv "$f.tmp" "$f"
}
c_apport() { unit_off "$APPORT_UNIT"; }
a_apport() {
  core_keep
  unit_turn_off "$APPORT_UNIT"
  # apport's stop leaves the pattern at `core`, a file where the process runs: with that, a later step
  # that fails would leave more dumps than before apply. The file of the next step sets it at every boot.
  sysctl -w "kernel.core_pattern=$CORE_PATTERN" >/dev/null
}

c_core() {
  same "$SYSCTL_FILE" "$(sysctl_content)" && [ "$(setting kernel.core_pattern)" = "$CORE_PATTERN" ] &&
    [ "$(setting fs.suid_dumpable)" = 0 ]
}
a_core() {
  core_keep
  sysctl_content | install_file "$SYSCTL_FILE" 644
  sysctl -p "$(p "$SYSCTL_FILE")" >/dev/null
}

STEPS=(
  "SSH: $SSH_USER's key only, no password, no root, no X11 (${DROPIN##*/}, checked, then loaded by sshd)|c_ssh|a_ssh"
  "Take $SSH_USER out of the $GROUP group|c_group|a_group"
  "Disable and stop $KDUMP_UNIT, unload the crash kernel|c_kdump|a_kdump"
  "Take crashkernel= out of the next boot's command line (${GRUB_DROPIN##*/}, update-grub)|c_boot|a_boot"
  "Disable and stop $APPORT_UNIT|c_apport|a_apport"
  "Discard every core dump in the kernel (${SYSCTL_FILE##*/}, loaded at once)|c_core|a_core"
)

# ---------- steps of remove ----------
c_r_core() { [ ! -e "$(p "$SYSCTL_FILE")" ] && [ ! -e "$(p "$CORE_BEFORE")" ]; }
a_r_core() {
  rm -f "$(p "$SYSCTL_FILE")"
  if [ -e "$(p "$CORE_BEFORE")" ]; then sysctl -p "$(p "$CORE_BEFORE")" >/dev/null; fi
  rm -f "$(p "$CORE_BEFORE")"
}

unit_back() {   # unit_back <unit>: enabled and started again, each only if it was before apply
  local f was_enabled="" was_active=""
  f=$(p "$STATE/$1.before")
  if [ -e "$f" ]; then read -r was_enabled was_active < "$f" || true; fi
  if [ "$was_enabled" = enabled ]; then systemctl enable "$1"; fi
  if [ "$was_active" = active ]; then
    systemctl start "$1" || echo "    $1 did not start: systemctl status $1"
  fi
  rm -f "$f"
}
c_r_apport() { [ ! -e "$(p "$STATE/$APPORT_UNIT.before")" ]; }
a_r_apport() { unit_back "$APPORT_UNIT"; }

c_r_boot() { [ ! -e "$(p "$GRUB_DROPIN")" ] && [ ! -e "$(p "$BOOT_CHANGED")" ]; }
a_r_boot() {
  rm -f "$(p "$GRUB_DROPIN")"
  update-grub
  rm -f "$(p "$BOOT_CHANGED")"
}

c_r_kdump() { [ ! -e "$(p "$STATE/$KDUMP_UNIT.before")" ]; }
a_r_kdump() {
  unit_back "$KDUMP_UNIT"
  if [ "$(unit_state is-active "$KDUMP_UNIT")" = active ] && ! crash_loaded; then
    echo "    no crash kernel is loaded: after a boot without crashkernel= there is no memory for one until the next reboot"
  fi
}

c_r_group() { [ ! -e "$(p "$GROUP_REMOVED")" ]; }
a_r_group() {
  if getent group "$GROUP" >/dev/null 2>&1; then gpasswd -a "$SSH_USER" "$GROUP"
  else echo "    there is no $GROUP group any more: nothing to put back"; fi
  rm -f "$(p "$GROUP_REMOVED")"
}

c_r_ssh() { [ ! -e "$(p "$DROPIN")" ] && [ ! -e "$(p "$LOADED")" ]; }
a_r_ssh() {
  rm -f "$(p "$DROPIN")"
  sshd -t || die "sshd -t refuses the configuration without $DROPIN (its message is above): sshd was not reloaded"
  ssh_reload || die "$SSH_UNIT did not reload: systemctl status $SSH_UNIT"
  rm -f "$(p "$LOADED")" "$(p "$KEPT")" "$(p "$KEPT_NONE")"
}

# SSH first: remove is a way back when the key does not sign in, and no later step that fails may keep it.
REMOVE_STEPS=(
  "Remove ${DROPIN##*/} and reload sshd|c_r_ssh|a_r_ssh"
  "Remove ${SYSCTL_FILE##*/} and put the kernel's core settings back|c_r_core|a_r_core"
  "Enable and start $APPORT_UNIT again, if apply turned it off|c_r_apport|a_r_apport"
  "Remove ${GRUB_DROPIN##*/} (update-grub): the next boot's command line as the packages write it|c_r_boot|a_r_boot"
  "Enable and start $KDUMP_UNIT again, if apply turned it off|c_r_kdump|a_r_kdump"
  "Put $SSH_USER back in the $GROUP group, if apply took it out|c_r_group|a_r_group"
)

# ---------- commands ----------
preconditions() {   # fills REASONS
  local t
  REASONS=()
  for t in "${TOOLS[@]}"; do command -v "$t" >/dev/null 2>&1 || REASONS+=("missing tool: $t"); done
  # A machine without kdump-tools has no kexec, and nothing to unload.
  if crash_loaded && ! command -v kexec >/dev/null 2>&1; then
    REASONS+=("missing tool: kexec (a crash kernel is loaded, and kexec unloads it)")
  fi
  key_reason
  [ -e "$(p "$GRUB_CFG")" ] ||
    REASONS+=("there is no $GRUB_CFG: this script takes crashkernel= out through GRUB only")
}

report_steps() {   # report_steps <step>...
  local i=0 e name check mark
  for e in "$@"; do
    i=$((i + 1)); name=${e%%"|"*}; check=${e#*"|"}; check=${check%%"|"*}
    if $check 2>/dev/null; then mark="done"; else mark="  --"; fi
    printf '  [%s] %d %s\n' "$mark" "$i" "$name"
  done
}
NOT_ROOT="not root: sshd's values (sshd -T) and the next boot's command line need root; steps 1 and 4 read as not done"
listed() {   # stdin, two spaces in; "none" when it is empty
  local l; l=$(cat)
  if [ -n "$l" ]; then sed 's/^/  /' <<<"$l"; else echo "  none"; fi
}
report_crash_dir() {
  echo "In $CRASH_DIR (this script deletes nothing; a dump holds memory, so delete what you do not need: sudo rm):"
  crash_files | listed
}
reserved_note() {
  local mb; mb=$(reserved_mb)
  [ "$mb" -gt 0 ] || return 0
  echo "The $mb MB reserved for the crash kernel return at the next reboot (this script never reboots)."
}

cmd_plan() {
  local r
  echo "Plan: SSH with $SSH_USER's key only, $SSH_USER out of $GROUP, no crash dump (nothing is changed by this command)"
  is_root || echo "  ($NOT_ROOT)"
  preconditions
  for r in "${REASONS[@]}"; do echo "  apply would refuse: $r"; done
  report_steps "${STEPS[@]}"
  report_crash_dir
}

cmd_status() {
  local out word g cfg
  is_root || echo "($NOT_ROOT)"
  report_steps "${STEPS[@]}"
  if is_root; then
    echo "sshd would use (sshd -T):"
    out=$(sshd_values) || out=""
    for word in "${SSH_WANT[@]}"; do grep -- "^${word%% *} " <<<"$out" || echo "${word%% *} unknown"; done | sort -u | sed 's/^/  /'
  fi
  g=$(groups_of_user) || g="unknown"
  echo "Groups of $SSH_USER: $g"
  for word in "$KDUMP_UNIT" "$APPORT_UNIT"; do
    echo "$word: $(unit_state is-enabled "$word" | xargs), $(unit_state is-active "$word" | xargs)"
  done
  if crash_loaded; then echo "Crash kernel: loaded"; else echo "Crash kernel: not loaded"; fi
  echo "Memory reserved for a crash kernel since the last boot: $(reserved_mb) MB"
  if grep -q "crashkernel=" "$(p /proc/cmdline)" 2>/dev/null; then echo "This boot's command line: has crashkernel= (until the next reboot)"
  else echo "This boot's command line: no crashkernel="; fi
  if is_root; then
    if ! cfg=$(cat "$(p "$GRUB_CFG")" 2>/dev/null); then echo "The next boot's command line: cannot read $GRUB_CFG"
    elif grep -q "crashkernel=" <<<"$cfg"; then echo "The next boot's command line: has crashkernel="
    else echo "The next boot's command line: no crashkernel="; fi
  fi
  echo "kernel.core_pattern: $(setting kernel.core_pattern)"
  echo "fs.suid_dumpable: $(setting fs.suid_dumpable)"
  report_crash_dir
}

run_steps() {   # run_steps <step>...
  local e i=0 name rest
  for e in "$@"; do
    i=$((i + 1)); name=${e%%"|"*}; rest=${e#*"|"}
    step "$i" "$name" "${rest%%"|"*}" "${rest#*"|"}"
  done
  CUR=""
}

cmd_apply() {
  local r
  TOTAL=${#STEPS[@]}
  CUR=0; CUR_NAME="Preconditions"
  echo "==> 0/$TOTAL Preconditions"
  is_root || die "not root: run it with sudo"
  preconditions
  if [ "${#REASONS[@]}" -gt 0 ]; then for r in "${REASONS[@]}"; do echo "    refused: $r" >&2; done; exit 1; fi
  echo "    ok"
  run_steps "${STEPS[@]}"
  echo "DONE: SSH accepts $SSH_USER's key only (no password, no root, no X11); no dump of the kernel or of a process is written."
  reserved_note
  report_crash_dir
  echo "Before closing this session, open a second one (ssh roberto-server) to see that the key still signs in."
  echo "If it does not, from this session: sudo rm $DROPIN && sudo systemctl reload ssh (SSH alone),"
  echo "or sudo bash $HERE/secure-host.sh remove (everything apply changed). Then: bash ${HERE%/*}/tests/stack_check.sh"
}

cmd_remove() {
  TOTAL=${#REMOVE_STEPS[@]}
  CUR=0; CUR_NAME="Preconditions"
  echo "==> 0/$TOTAL Preconditions"
  is_root || die "not root: run it with sudo"
  echo "    ok"
  run_steps "${REMOVE_STEPS[@]}"
  rmdir "$(p "$STATE")" 2>/dev/null || true
  echo "DONE: sshd reads its other files again (a password login is back if one of them allows it), and crash dumps are as they were before apply; crashkernel= returns at the next reboot."
}

case $CMD in
  plan) cmd_plan ;;
  status) cmd_status ;;
  apply) cmd_apply ;;
  remove) cmd_remove ;;
esac
