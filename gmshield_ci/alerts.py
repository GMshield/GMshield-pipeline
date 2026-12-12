"""The alert channel and the journal shared by the backups (Story 10.6 part B) and the monitor (Story 10.7).

One sender, one address: mails go from the Resenha Gmail sender of the backend's account mails (its app password,
`GMSHIELD_MAIL_APP_PASSWORD`, in `backend.env`) to `GMSHIELD_BACKUP_ALERT_TO` in `backup.env`. Every outcome is one
JSON line on standard output (the journal) and in `state/<folder>/history.jsonl`. Lines and mails carry ids, sizes,
counts and codes only: never a key, a password, a name, an address or any library content.
"""
from __future__ import annotations

import contextlib
import json
import smtplib
import socket
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

BACKUP_ENV = "backup.env"
BACKEND_ENV = "backend.env"
ALERT_TO = "GMSHIELD_BACKUP_ALERT_TO"
MAIL_PASSWORD = "GMSHIELD_MAIL_APP_PASSWORD"

# The sender of the backend's account mails (GMshield-backend application.yaml, gmshield.mail).
MAIL_HOST, MAIL_PORT, MAIL_FROM, MAIL_FROM_NAME = "smtp.gmail.com", 587, "resenhasecretarpg@gmail.com", "GMshield"
SMTP_TIMEOUT = 30


def read_env(path: Path) -> dict[str, str]:
    """KEY=VALUE lines; nothing is ever printed from them."""
    values: dict[str, str] = {}
    try:
        text = path.read_text()
    except OSError:
        return values
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Journal:
    """One JSON line per outcome: standard output (the journal) and state/<folder>/history.jsonl.

    `history=False` (the monitor's dry run) writes standard output only.
    """

    def __init__(self, state_dir: Path, out=None, folder: str = "backups", history: bool = True):
        self.dir = state_dir / folder
        self.out = out
        self.history = history

    def line(self, event: str, **fields) -> dict:
        record = {"time": now_iso(), "event": event, **fields}
        text = json.dumps(record, sort_keys=False)
        print(text, file=self.out, flush=True)
        if self.history:
            with contextlib.suppress(OSError):
                self.dir.mkdir(parents=True, exist_ok=True)
                with open(self.dir / "history.jsonl", "a") as fh:
                    fh.write(text + "\n")
        return record


# The file of GMshield-pipeline that holds each section a mail names.
DOC_FILES = {"Backups and the restore test": "docs/backups.md", "Monitoring and alerts": "docs/monitoring.md"}


class Alerts:
    """Mails an alert through the backend's Gmail sender to the address in backup.env. Never raises.

    `unit` and `doc` name, in the mail's last line, where the details are: the systemd unit's journal and the
    section of the pipeline's docs/ (`DOC_FILES` gives its file). `label` names the second line's value
    ("code: dump_failed", "part: postgres").
    """

    def __init__(self, secrets_dir: Path, journal: Journal, smtp_factory=None, *,
                 unit: str = "gmshield-backup", doc: str = "Backups and the restore test", label: str = "code"):
        self.secrets_dir = secrets_dir
        self.journal = journal
        self.smtp_factory = smtp_factory or smtplib.SMTP
        self.unit = unit
        self.doc = doc
        self.label = label

    def send(self, event: str, code: str, **fields) -> bool:
        to = read_env(self.secrets_dir / BACKUP_ENV).get(ALERT_TO, "")
        password = read_env(self.secrets_dir / BACKEND_ENV).get(MAIL_PASSWORD, "").replace(" ", "")
        if "@" not in to or not password:
            self.journal.line("alert.not_sent", alert=event, code=code,
                              reason="no alert address" if "@" not in to else "no mail app password")
            return False
        msg = EmailMessage()
        msg["From"] = f"{MAIL_FROM_NAME} <{MAIL_FROM}>"
        msg["To"] = to
        msg["Subject"] = f"GMshield {event}: {code}"
        lines = [f"{event} on {socket.gethostname()} at {now_iso()}", f"{self.label}: {code}", ""]
        lines += [f"{k}: {v}" for k, v in fields.items()]
        lines += ["", f"Details: journalctl -u {self.unit} on roberto-server (docs: GMshield-pipeline "
                      f"{DOC_FILES.get(self.doc, 'README.md')}, \"{self.doc}\")."]
        msg.set_content("\n".join(lines) + "\n")
        try:
            with self.smtp_factory(MAIL_HOST, MAIL_PORT, timeout=SMTP_TIMEOUT) as smtp:
                smtp.starttls(context=ssl.create_default_context())  # NOSONAR(S4830) the default context verifies Gmail's certificate and host name
                smtp.login(MAIL_FROM, password)
                smtp.send_message(msg)
            return True
        except (OSError, smtplib.SMTPException) as e:
            self.journal.line("alert.not_sent", alert=event, code=code, reason=type(e).__name__)
            return False
