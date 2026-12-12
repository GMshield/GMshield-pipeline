# Server hardening

Three scripts confine roberto-server itself, each with `plan`, `apply` and `status`: `deploy/secure-network.sh` (what containers may send to the internet, and who reaches SSH), `deploy/secure-host.sh` (SSH with the key only, no crash dumps) and `deploy/secure-ollama.sh` (Ollama reachable from the model network only; architecture decision AD-29). They need sudo, so Dalton runs them; their place in a first deploy is in [installation.md](installation.md#first-deploy-of-the-data-stack). Read the lockout warnings before running either SSH step.

## Outbound filter and SSH

`sudo bash deploy/secure-network.sh
plan|apply|status|remove` (after `stack.sh up`, since it needs `gmshield-tunnel`; `plan` works without
sudo and says which checks need root). Every step checks first, a rerun changes nothing, and a failed
step names itself. `apply` refuses before its first step when a tool or one of the two networks is missing,
Docker does not use its iptables driver, ufw is not active, or ufw's default for incoming is not deny or
reject (`ufw status verbose`): with a default of allow, removing rules would close nothing. It also
refuses while this server's DNS server (systemd-resolved's list in `/run/systemd/resolve/resolv.conf`, or
`/etc/resolv.conf` without it) is a private address other than `DNS_SERVER`: the containers' names would
stop resolving. Run
`sudo bash deploy/secure-network.sh plan` first: as root it also lists the ufw rules step 5 would remove
and the ones it would stop at.

- *What a container may send.* A chain of its own, `GMSHIELD-EGRESS`, reached first from Docker's
  `DOCKER-USER` chain for the two subnets. In order: traffic between two containers of the same network
  passes on to Docker's rules; DNS (port 53, UDP and TCP) to the router (`DNS_SERVER=192.168.15.1`)
  passes, because Docker's resolver forwards from the container's network to the DNS server DHCP names,
  the router; anything else to a private range (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10) is
  refused, DNS to any other LAN device included; DNS to a public address passes, so names still resolve if
  DHCP ever hands out a public DNS server; then `gmshield-outbound` may send TCP 443 and 587, and `gmshield-tunnel` port 7844, TCP and UDP, which is all Cloudflare's
  ["Tunnel with firewall"](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/)
  page requires (read 2026-12-05; its optional update checks on 443 stay closed, so the stack starts
  `cloudflared` with `--no-autoupdate`; without those destinations it only logs an error, as that page
  says); everything else is refused. Refused means rejected at once, so an app that tries a
  closed port gets an error instead of waiting. No destination address is listed: cloud services change
  theirs.
- *At boot and when Docker restarts.* `apply` installs `/usr/local/sbin/gmshield-egress-rules` and
  `gmshield-egress.service`, which runs it before `docker.service` at every boot: the chain and
  `DOCKER-USER` exist, with the jumps, before Docker starts a container, and Docker keeps a `DOCKER-USER`
  chain it finds. A Docker restart leaves both alone. If the unit ever fails, Docker still starts and the
  two networks are not filtered: `status`, `tests/stack_check.sh` and the monitor (`unit.down`, part
  `gmshield-egress.service`, mailed within 10 minutes) then show it (`journalctl -u gmshield-egress.service`).
- *SSH.* What a container sends to the server itself (a network's gateway, the LAN address) is decided by
  ufw, not by that chain. `apply` allows 22/tcp from the LAN `192.168.15.0/24`, as the first rule of ufw's
  list (`ufw prepend`), so that no deny further down comes before it, and removes every other rule
  that lets SSH in (any address, IPv6, the `OpenSSH` profile, a `limit` rule), so no Docker subnet and no
  IPv6 address reaches port 22. It keeps the removed rules, as `ufw show added` wrote them, in
  `/var/lib/gmshield/secure-network/`. A rule it cannot remove whole (a port list or range that includes
  22, an allow for every port or for every TCP port) stops the step and is named, to be removed by hand.
  The LAN range and the router's address are constants of the script (`LAN=192.168.15.0/24`,
  `DNS_SERVER=192.168.15.1`): **before the router's range changes, change both there and run
  `apply`**, or SSH stops answering once the server has its new address, and the containers' names stop
  resolving.
- *No lockout.* The two SSH steps refuse to run when this session's SSH client (read from the processes
  above the script, since sudo does not pass `SSH_CONNECTION` on) is outside the LAN, when any established
  connection to port 22 comes from outside it (`ss`: this also covers a session under tmux or screen, a
  detached job and the other open sessions; `status` lists them), when those connections cannot be listed,
  or when the server has no address in the LAN; the message names the address and the subnet, and the
  steps already done stay done. **Before closing the session that ran `apply`, open a second one.** If it
  does not open: `sudo bash deploy/secure-network.sh remove` from the session still open, or
  `sudo ufw allow 22/tcp` at the server's console. From then on the server answers SSH on IPv4 from the
  LAN only.
- *`remove`* puts back the SSH rules `apply` removed, at the end of ufw's list (not where they were), takes
  out the LAN rule if `apply` added it and a rule that allows SSH from anywhere is there again (a narrower
  rule does not replace it: the LAN rule then stays, and `remove` says so), and removes the unit, the chain
  with its jumps and the rule script.

Rehearsed on 2026-12-05 in a throwaway container with the server's versions (Ubuntu 26.10, systemd,
Docker 29.7.2, iptables 1.8.11, ufw 0.36.2, sshd, sudo-rs): the rows below held after `apply`, after a
Docker restart and after a reboot (the unit finished before `dockerd` started), and failed when the rules
were taken out by hand. `tests/stack_check.sh` proves it on the server from two probe containers: on
`gmshield-outbound`, 443, 587 and DNS answer, and port 80, Cloudflare's port, the router and the server's
SSH (at the gateway and at the LAN address) do not; on `gmshield-tunnel` with `gmshield-edge`, the
frontend, Cloudflare's port and DNS answer, and 443, the router, the server's SSH and every address of
the backend do not. A router row is a SKIP when the router does not answer on that port from the server
itself (the row would pass with or without the filter), and the backend rows are one SKIP when the backend
is not running. Until `apply` has run on a machine all those rows are one SKIP.

## SSH with the key only, and no crash dump

`sudo bash deploy/secure-host.sh
plan|apply|status|remove` (`plan` works without sudo and says which checks need root). Every step checks
first, a rerun changes nothing, a failed step names itself and a rerun resumes there. The script never
reboots, removes no package, deletes nothing from `/var/crash`, and touches neither Docker's settings nor
the firewall. `apply` refuses before its first step when `roberto` has no authorized key
(`~roberto/.ssh/authorized_keys` missing, or without a key line that is not limited to one command with
`command=`), when sshd reads its keys from another file (`AuthorizedKeysFile`, from `sshd -T`), when a
tool is missing (`kexec` only while a crash kernel is loaded), or when there is no `/boot/grub/grub.cfg`.
It does not check the owner and modes of the key file and of the folders above it, nor a `from=` limit on
the key: the second session, below, is the proof that the key signs in. Its six steps:

1. *SSH.* `/etc/ssh/sshd_config.d/00-gmshield.conf`: `PasswordAuthentication no`,
   `KbdInteractiveAuthentication no`, `PermitRootLogin no`, `X11Forwarding no`, `AllowUsers roberto`,
   `MaxAuthTries 3`. sshd keeps the first value it reads, and this file is read before cloud-init's
   `50-cloud-init.conf` (which allows passwords) and before the main file's own `X11Forwarding yes`, which
   comes after its `Include` line. TCP forwarding stays: the Ollama and trial tunnels use it. With the file
   in place the step runs `sshd -t`, then reads `sshd -T`: every value above, `PubkeyAuthentication yes`,
   and `roberto` as the only allowed user (`AllowUsers` adds up over every file that has one). It also
   looks for a `Match` line in the main file and in every drop-in: `sshd -T` applies no `Match` block, and
   such a block overrides these values for the connections it names, wherever its file sorts. If any of
   this fails, because another file is read first, a file has a `Match` block or sshd refuses the
   configuration, the drop-in goes back as it was (removed, or the earlier content), sshd is not reloaded,
   and the step fails with what was wrong. Only then is sshd reloaded (`systemctl reload ssh.service`,
   never a restart: the open sessions stay), and the running sshd is asked, by a client on `127.0.0.1` that
   sends no key and tries no password, which sign-in methods it offers. Anything but `publickey` alone, or
   no answer while sshd runs (or `ssh.socket` starts it), and the drop-in goes back and sshd is reloaded
   again. A run that stops inside this step (a failed command, Ctrl-C, a dropped session) puts the drop-in
   back as it exits. The step counts as done only when the file is exact, sshd was reloaded with it,
   `sshd -T` still shows the values, no file has a `Match` line, and the running sshd offers `publickey`
   alone. `MaxAuthTries 3` also refuses a client that offers more than three keys before the right one
   ("Too many authentication failures"): the workstation's `IdentitiesOnly yes` sends the one key.
2. *The `lxd` group.* `roberto` leaves it (`gpasswd -d`): membership amounts to root, and LXD is not
   installed, only its installer's stub. `docker` and `sudo` stay. A session that is already open keeps the
   group until it ends.
3. *The kernel's dump, now.* `kdump-tools.service` is disabled and stopped; its stop unloads the crash
   kernel, and the step unloads it itself if it is still there (`kexec -p -u`, or `kexec -s -p -u` on a
   locked-down kernel).
4. *The kernel's dump, at the next boot.* `/etc/default/grub.d/zz-gmshield-no-crashkernel.cfg` is read by
   `update-grub` after the package's `kdump-tools.cfg` and takes `crashkernel=` out of the command line
   again, whatever else is on it; then `update-grub`. The 512 MB reserved for the crash kernel return at
   the next reboot; `apply` says so and does not reboot. The package stays installed, so `remove` needs no
   network.
5. *apport.* `apport.service` is disabled and stopped. Stopping it sets the kernel's pattern to `core` (a
   file where the process runs), so the step sets `kernel.core_pattern=|/bin/false` itself right after the
   stop (`sysctl -w`): a run that stops before the next step leaves no core files behind.
6. *Every process's dump.* `/etc/sysctl.d/99-gmshield-no-core-dumps.conf`, loaded at once:
   `kernel.core_pattern=|/bin/false` and `fs.suid_dumpable=0`. The kernel hands each core dump to a
   program that reads nothing, so no core file is written. The pattern is one setting for the whole
   machine, the containers included, and a pipe is not subject to a process's core-file limit: Docker's
   `daemon.json` is not changed and no container is recreated.

`plan`, `apply` and `status` list what is in `/var/crash` besides kdump's `kexec_cmd` and an empty `kdump_lock` (kdump's udev rule runs
`kdump-config try-reload` at every boot, service off or not; with no memory reserved it loads nothing). A dump holds
memory, the encrypted volume's key included, and `/var/crash` is on the root volume, which is not
encrypted: delete what is listed (`sudo rm`), the script never does.

- *Before closing the session that ran `apply`*, open a second one: `ssh roberto-server` from the
  workstation. It must sign in with the key, without asking for a password. `sudo bash
  deploy/secure-host.sh status` prints the values sshd uses, and `bash tests/stack_check.sh` asks sshd, as
  a client would, which sign-in methods it offers: `publickey` alone.
- *If the second session does not open,* from the session still open:
  `sudo rm /etc/ssh/sshd_config.d/00-gmshield.conf && sudo systemctl reload ssh` puts SSH alone back as it
  was and leaves the crash dumps off (a later `apply` writes the drop-in again). `sudo bash
  deploy/secure-host.sh remove` does the same as its first step, then also turns the crash dumps back on.
  *From the server's console* (keyboard and screen, signed in as `roberto` with the password, which the
  console still takes): the same `sudo rm … && sudo systemctl reload ssh`.
- *`remove`* puts back what `apply` changed and nothing else, from what `apply` recorded in
  `/var/lib/gmshield/secure-host/`, in this order: the SSH drop-in removed with sshd reloaded (first, so
  that no later step that fails keeps SSH as `apply` left it), the kernel's core settings as they were,
  each of the two units enabled and started again only if it was, `crashkernel=` on the next boot's command
  line (`update-grub` without the file), and `roberto` in `lxd` only if `apply` took it out. Password
  logins are then back, since cloud-init's file allows them, and so are the crash dumps.

Rehearsed on 2026-12-05 in a throwaway container with the server's sshd (Ubuntu 26.10, OpenSSH 10.5p1)
and its configuration (the main file, cloud-init's drop-in allowing passwords): before `apply` sshd
offered `publickey,password` and let root in with a key; after it, `sshd -T` showed the six values, sshd
offered `publickey` alone, root's key was refused, a session opened before `apply` stayed alive through
the reload, and TCP forwarding still worked. A drop-in sorting first that allowed passwords, and a file
sshd refuses, each left the drop-in out and sshd as it was. `update-grub` was a stand-in there that sources
the files with the lines of the real `grub-mkconfig`, in `dash`; the kernel steps ran against stand-ins
(`tests/test_secure_host.py` covers them). OpenSSH 10 prints the keywords of `sshd -T` as the manual spells
them (`PasswordAuthentication no`); the script lowers them, so `status` shows `passwordauthentication no`.
What step 1 gained after that rehearsal was rehearsed the same way, the same day, with the real sshd and
the real client: the script's own question read `publickey` from the client's "Permission denied
(publickey)." and a rerun said "already done"; with a `Match` block that only an `Include` reaches, sshd
still offered `publickey,password` after the reload, so the drop-in went back and sshd was reloaded again
(root's key signed in again); a `Match` line in a drop-in was reported and nothing was loaded; INT to the
script, INT and HUP to its whole process group, sent while `sshd -t` ran, each left no drop-in, no state
folder and sshd as it was; `remove` took the drop-in out first and sshd offered `publickey,password`
again. Each such question counts with sshd as a connection that did not try to sign in (`PerSourcePenalties`,
on by default: 1 s each, refused from 15 s): 17 in a row within two seconds were answered and the 18th was
refused, after which sshd refused every connection from `127.0.0.1` for about 15 s, a key login included,
and no other address. `apply` asks twice (up to four times when sshd is silent), `status` and the stack
check once each: far from that, unless one of them runs in a loop.
`tests/stack_check.sh` shows the result on the server without sudo: the main file's first setting is its
`Include` of the drop-ins, the drop-in is the first file of its folder and holds its six settings and
nothing else, sshd offers `publickey` alone, `roberto` is not in `lxd` and keeps `docker` and `sudo`, no
crash kernel is loaded, both units are off (as the script counts it: neither started at boot nor running),
the kernel's two settings and the two files are there, a process crashed on purpose on the server and one
in a container leave no core file and no report, and `/var/crash` holds no dump. The sign-in row is a SKIP
only when the connection to `127.0.0.1:22` itself fails; any other answer without the list of methods is a
FAIL with ssh's message. One more row compares the drop-in with the copy sshd was last reloaded with
(`/var/lib/gmshield/secure-host/ssh-dropin.loaded`); it is a SKIP where `/var/lib/gmshield` is closed to
`roberto` (`encrypt-volume.sh` creates it with mode 700). What needs root (`sshd -T`,
`/boot/grub/grub.cfg`) is one SKIP that names the command, and the row of this boot's command line is a
SKIP until the reboot that drops `crashkernel=`. Until `apply` has run on a machine all those rows are one
SKIP.

## Ollama

`sudo bash deploy/secure-ollama.sh plan|apply|status` (after `stack.sh up`, since
it needs `gmshield-model`): removes `qwen3.5:4b`, lets only `172.30.5.0/24` reach `172.30.5.1:11434` in
ufw (inserted above the existing deny) and removes the old `172.16.0.0/12` rule, adds the drop-in
`zz-gmshield.conf` (listen on the gateway, after Docker, `OLLAMA_MAX_LOADED_MODELS=1`; `network.conf`
moves to `/var/lib/gmshield/secure-ollama/`), points `/usr/local/bin/ai-healthcheck` at the new address
and restarts Ollama. An SSH tunnel to Ollama must now target `172.30.5.1:11434`.
