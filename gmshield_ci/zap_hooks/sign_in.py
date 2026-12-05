"""ZAP scan hook (Story 10.8 part B): every request of the active staging scan carries the run's session.

Mounted read-only into the ZAP container and loaded with `--hook=/zap/hooks/sign_in.py` by the packaged scan
scripts (zap-api-scan.py, zap-full-scan.py), which call `zap_started(zap, target)` once ZAP answers. It adds one
replacer rule: header GMSHIELD_SIGN_IN_HEADER set to GMSHIELD_SIGN_IN_VALUE (added when absent) on every URL that
matches GMSHIELD_SIGN_IN_URL, the regex that leaves out [dast.sign_in].keep_out. The value reaches the container
through the docker CLI's environment only, and is never printed here. Runs with the ZAP image's own Python and
its zapv2 client: no import beyond the standard library.

Before ZAP shuts down, `zap_pre_shutdown(zap)` counts the messages in ZAP's history whose request carried that
header and whose answer was neither 401 nor 403, and prints "GMshield sign-in hook: N signed-in answers": the
pipeline fails the scan when the line is missing or N is 0, so a session that never reached ZAP's own requests
cannot pass unseen.
"""
import os

RULE = "gmshield-sign-in"
MARKER = "GMshield sign-in hook: session rule added"   # the pipeline looks for it in zap.log
COUNTED = "GMshield sign-in hook: {} signed-in answers"
PAGE = 500
REFUSED = ("401", "403")


def zap_started(zap, target):
    name = os.environ.get("GMSHIELD_SIGN_IN_HEADER", "")
    value = os.environ.get("GMSHIELD_SIGN_IN_VALUE", "")
    url = os.environ.get("GMSHIELD_SIGN_IN_URL", "")
    if not name or not value or not url:
        raise RuntimeError("GMshield sign-in hook: the session header, its value or the URL regex is missing")
    answer = zap.replacer.add_rule(description=RULE, enabled="true", matchtype="REQ_HEADER", matchregex="false",
                                   matchstring=name, replacement=value, url=url)
    if answer != "OK":
        raise RuntimeError("GMshield sign-in hook: ZAP refused the replacer rule")
    print(f"{MARKER} ({name}, every URL but those matching {url})", flush=True)


def _carries(request_header, name):
    """Whether a request header block holds the header `name` (its first line is the request line)."""
    for line in str(request_header or "").splitlines()[1:]:
        if ":" in line and line.split(":", 1)[0].strip().lower() == name.lower():
            return True
    return False


def _answered(response_header):
    """Whether there was an answer, and it was neither 401 nor 403. The status is read from the first line alone:
    a status line may have no reason phrase (the backend answers "HTTP/1.1 404" then its headers), and ZAP records
    a request that got no answer as "HTTP/1.0 0"."""
    lines = str(response_header or "").splitlines()
    parts = lines[0].split() if lines else []
    return len(parts) > 1 and parts[1].isdigit() and int(parts[1]) >= 100 and parts[1] not in REFUSED


def zap_pre_shutdown(zap):
    name = os.environ.get("GMSHIELD_SIGN_IN_HEADER", "")
    if not name:
        return
    count, start = 0, 1
    try:
        while True:
            page = zap.core.messages(start=str(start), count=str(PAGE))
            if not page:
                break
            count += sum(1 for m in page if _carries(m.get("requestHeader"), name)
                         and _answered(m.get("responseHeader")))
            if len(page) < PAGE:
                break
            start += len(page)
    except Exception as e:   # the line is then missing, and the pipeline fails the scan
        print(f"GMshield sign-in hook: the messages could not be counted ({type(e).__name__})", flush=True)
        return
    print(COUNTED.format(count), flush=True)
