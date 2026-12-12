# Encrypted volume

Everything persistent on roberto-server sits on one encrypted volume that the TPM unlocks at boot (architecture decision AD-24). This page says what is on it, how `deploy/encrypt-volume.sh` sets it up, how to read its `status`, how to open the volume with the recovery key when the TPM does not, and how to grow it.

Everything persistent on roberto-server lives on one LUKS2 volume that the TPM unlocks at boot, so a
removed disk exposes nothing: `/var/lib/gmshield/volume.luks`, a 150 GiB container file on the root
filesystem, mounted at `/srv/gmshield`. Its subfolders are bind-mounted back onto the old paths, so
nothing else changes (not Docker, not Compose, not the pipeline's `install_id`):

| Path | Volume subfolder |
|---|---|
| `/var/lib/docker` (named volumes: Postgres, Redis, Qdrant, registry, SonarQube) | `docker` |
| `/var/lib/containerd` (image layers) | `containerd` |
| `~/gmshield-ci` (secrets, certificates, state, work, artifacts, cache, mirrors, runner) | `gmshield-ci` |
| `~/stack` (data stack: a copy of `infra/`, `.env`, `redis-users.acl`, `secrets/`) | `stack` |
| `~/.config/gmshield` (GitHub token) | `config-gmshield` |

Swap is a 4 GiB logical volume (`ubuntu-vg/gmshield_swap`) encrypted with a new random key at each
boot (`/dev/mapper/cryptswap`); `/swap.img` is gone. Boot never depends on the volume (`nofail`), but
Docker, containerd, `gmshield-ci` and `gmshield-dashboard` carry `RequiresMountsFor=` drop-ins, so they
never start on empty folders: if the volume does not unlock, SSH still comes up and they stay down.

## Setting it up

Run it once, when no pipeline run is going, from the spare checkout `~/gmshield-ci-runner-checkout`
(not from `~/gmshield-ci/runner`, which lives in a store that the script moves), inside `tmux` or
`screen` so a dropped SSH connection does not stop it, and directly in the terminal (not through
`tee` or a logger: the recovery key is printed once):

1. `bash deploy/encrypt-volume.sh plan` changes nothing; with `sudo` it also measures the stores.
2. `sudo bash deploy/encrypt-volume.sh setup` shows where the volume goes and the space it uses, asks
   for `yes`, prints the recovery key, asks for `saved` and then for the key typed back (checked
   against the volume), then stops the CI, the dashboard, every container, Docker and containerd,
   copies the stores, bind-mounts them and starts everything again. It refuses if a pipeline run is
   still going after 15 minutes. The originals stay under `<path>.plain`, and `/swap.img` is only
   switched off. Add `--dry-run` to print every command instead.
3. Reboot.
4. `sudo bash deploy/encrypt-volume.sh status`, then `sudo bash deploy/encrypt-volume.sh finish`: it
   checks that the TPM unlocked the volume at this boot and that every bind mount, the encrypted swap
   and the data stack are up; only then it deletes the `.plain` copies and `/swap.img` (not before)
   and trims the free blocks (plain-text blocks may still remain in the SSD's spare area).

Every step checks first whether it is already done, so after `FAILED at step N` fix the cause and run
the same command again. A failed copy leaves the originals in place and restarts the services on them.

## Status and recovery

**Reading `status`:** `[done]` or `[  --]` for each setup and finish step; then the volume (open, key
slots, mount), each bind mount, the swap and the data stack; then the finish checks, `all pass` or
each failing one by name. After setup and a reboot expect: key slots `recovery tpm2`, every bind mount
active, encrypted swap active, postgres and redis healthy, qdrant and registry up.

**Recovery key:** the TPM slot is bound to no PCRs (the laptop boots in legacy BIOS, where PCRs add
breakage without protection), so the volume opens on this machine by itself: it protects a removed
disk, not a stolen laptop. If the TPM ever fails to unlock it (TPM cleared, board replaced, disk moved),
Docker stays down; open the volume under its usual name with the recovery key, then start everything:

```bash
sudo systemd-cryptsetup attach gmshield /var/lib/gmshield/volume.luks - luks   # type the recovery key
sudo mount -a
sudo systemctl start containerd docker gmshield-dashboard gmshield-ci.timer ai-healthcheck.timer
cd ~/stack && docker compose up -d
# put a working TPM slot back (asks for the recovery key again):
sudo systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs= /var/lib/gmshield/volume.luks
```

`status` reads the unit `systemd-cryptsetup@gmshield`, so until the next reboot it may report the
volume as not open even though the mounts work.

## Growing the volume

The container file can grow later without downtime (`cryptsetup resize` may ask for a key: type the
recovery key):

```bash
sudo fallocate -l 200G /var/lib/gmshield/volume.luks
sudo losetup -c "$(losetup -j /var/lib/gmshield/volume.luks | cut -d: -f1)"
sudo cryptsetup resize gmshield
sudo resize2fs /dev/mapper/gmshield
```
