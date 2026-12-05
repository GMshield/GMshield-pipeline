#!/usr/bin/env python3
"""A fake `docker` for tests/test_stack.py.

Each call is appended to $STUB_LOG (one line, arguments joined by spaces); what psql receives on
stdin is appended to $STUB_LOG.psql. $STUB_NO_QDRANT_VOLUME makes `docker volume inspect` fail;
$STUB_OLD_NETWORK makes rpg_default exist (with $STUB_OLD_NETWORK_USED: a container on it).

The data services' containers are kept in $STUB_LOG.ids, as how many each service has had: `compose up -d`
creates the missing ones, and replaces those named after --force-recreate or in $STUB_COMPOSE_REPLACES
(what Compose does by itself when a service's definition changed); `compose ps -q <service>` prints the
id. `docker inspect <name>` (an app) says it is running unless $STUB_STOPPED names it; $STUB_RESTART_FAILS
makes `docker restart` fail.
"""
import json
import os
import sys

ARGS = sys.argv[1:]
LOG = os.environ["STUB_LOG"]
IDS = LOG + ".ids"
SERVICES = ("postgres", "redis", "qdrant")


def containers() -> dict:
    if not os.path.exists(IDS):
        return {}
    with open(IDS) as fh:
        return json.load(fh)


def main() -> int:
    with open(LOG, "a") as fh:
        fh.write(" ".join(ARGS) + "\n")
    if ARGS[:1] == ["compose"]:
        if "version" in ARGS:
            print("Docker Compose version v2.40.3")
        elif "ps" in ARGS and "-q" in ARGS:
            had = containers().get(ARGS[-1])
            if had:
                print(f"{ARGS[-1]}-{had}")
        elif "ps" in ARGS:
            print("healthy")
        elif "up" in ARGS:
            had = containers()
            if "--force-recreate" in ARGS:
                replaced = [a for a in ARGS if a in SERVICES]
            else:
                replaced = [s for s in SERVICES if s not in had] + os.environ.get("STUB_COMPOSE_REPLACES", "").split()
            for svc in replaced:
                had[svc] = had.get(svc, 0) + 1
            with open(IDS, "w") as fh:
                json.dump(had, fh)
        elif "exec" in ARGS and "psql" in ARGS:
            with open(LOG + ".psql", "a") as fh:
                fh.write(sys.stdin.read())
        return 0
    if ARGS[:2] == ["volume", "inspect"]:
        return 1 if os.environ.get("STUB_NO_QDRANT_VOLUME") else 0
    if ARGS[:2] == ["network", "inspect"]:
        return 0 if os.environ.get("STUB_OLD_NETWORK") else 1
    if ARGS[:1] == ["inspect"]:
        print("false" if ARGS[-1] in os.environ.get("STUB_STOPPED", "").split() else "true")
        return 0
    if ARGS[:1] == ["restart"]:
        return 1 if os.environ.get("STUB_RESTART_FAILS") else 0
    if ARGS[:2] == ["ps", "-a"]:
        if os.environ.get("STUB_OLD_NETWORK_USED"):
            print("abc123")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
