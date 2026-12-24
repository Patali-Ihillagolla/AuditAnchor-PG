#!/usr/bin/env bash
# Throwaway local PostgreSQL cluster for DEVELOPMENT AND TESTS ONLY.
# It is not a deployment tool and is not a security boundary: the database host
# and the trust host share one machine and one cluster here.
#
# Usage:   scripts/dev_postgres.sh up | down | status
#
# Reads AA_ADMIN_USER / AA_ADMIN_PASSWORD (the bootstrap superuser) from the
# environment, for example:   set -a; source .env; set +a
# Optional: AA_DEV_PG_PORT (default 54329), AA_DEV_PG_DIR (default ./.dev-pg),
#           PG_BIN (directory containing initdb and pg_ctl).
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "error: PostgreSQL refuses to run as root; run this script as a normal user." >&2
    exit 1
fi

cmd="${1:-}"
dir="${AA_DEV_PG_DIR:-.dev-pg}"
port="${AA_DEV_PG_PORT:-54329}"
mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
data="$dir/data"
run="$dir/run"

find_bin() {
    if [ -n "${PG_BIN:-}" ]; then echo "$PG_BIN"; return; fi
    if command -v pg_config >/dev/null 2>&1; then pg_config --bindir; return; fi
    # shellcheck disable=SC2012
    ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n 1
}

bin="$(find_bin)"
if [ -z "$bin" ] || [ ! -x "$bin/pg_ctl" ]; then
    echo "error: PostgreSQL binaries not found. Install PostgreSQL or set PG_BIN." >&2
    exit 1
fi

case "$cmd" in
up)
    if [ ! -f "$data/PG_VERSION" ]; then
        : "${AA_ADMIN_USER:?AA_ADMIN_USER must be set}"
        : "${AA_ADMIN_PASSWORD:?AA_ADMIN_PASSWORD must be set}"
        umask 077
        pwfile="$(mktemp)"
        trap 'rm -f "$pwfile"' EXIT
        printf '%s' "$AA_ADMIN_PASSWORD" >"$pwfile"
        "$bin/initdb" -D "$data" -U "$AA_ADMIN_USER" --auth=scram-sha-256 \
            --pwfile="$pwfile" -E UTF8 >/dev/null
        rm -f "$pwfile"
        mkdir -p "$run"
        {
            echo "listen_addresses = '127.0.0.1'"
            echo "port = $port"
            echo "unix_socket_directories = '$run'"
            echo "password_encryption = 'scram-sha-256'"
            echo "log_connections = on"
            echo "log_disconnections = on"
        } >>"$data/postgresql.conf"
        echo "initialised new cluster in $data"
    fi
    mkdir -p "$run"
    "$bin/pg_ctl" -D "$data" -l "$dir/postgres.log" -w start >/dev/null
    echo "PostgreSQL listening on 127.0.0.1:$port (log: $dir/postgres.log)"
    ;;
down)
    "$bin/pg_ctl" -D "$data" -m fast -w stop
    ;;
status)
    "$bin/pg_ctl" -D "$data" status
    ;;
*)
    echo "usage: $0 up|down|status" >&2
    exit 1
    ;;
esac
