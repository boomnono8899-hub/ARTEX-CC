#!/bin/sh
# Entrypoint of the compose file's postgres service. The database password
# is POSTGRES_PASSWORD when it is set, else one generated on first start
# and kept in the secrets volume. A data volume created before there was a
# generated password gets one too, set in single-user mode before the
# server starts. It writes the password to pg-password and, for artex, a
# pgpass file that applies to postgres:5432 only. Both are readable by root
# alone. Deleting pg-password and restarting postgres rotates the password.
set -eu
umask 077

secrets=/run/artex-secrets
password_file="$secrets/pg-password"

if [ -n "${POSTGRES_PASSWORD:-}" ]; then
    printf '%s' "$POSTGRES_PASSWORD" >"$password_file"
elif [ ! -s "$password_file" ]; then
    password=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
    if [ -s "$PGDATA/PG_VERSION" ]; then
        # Errors only: a failed statement's log line repeats the password.
        if ! out=$(printf 'ALTER ROLE "%s" PASSWORD '"'"'%s'"'"';\n' "$POSTGRES_USER" "$password" |
            su-exec postgres postgres --single -D "$PGDATA" "$POSTGRES_DB" 2>&1) ||
            printf '%s\n' "$out" | grep -qE 'ERROR|FATAL|PANIC'; then
            echo "artex: setting a generated password for role $POSTGRES_USER failed:" >&2
            printf '%s\n' "$out" | grep -E 'ERROR|FATAL|PANIC' >&2
            exit 1
        fi
        echo "artex: replaced the password of role $POSTGRES_USER with a generated one"
    fi
    printf '%s' "$password" >"$password_file"
fi

escaped=$(sed 's/[\\:]/\\&/g' "$password_file")
printf 'postgres:5432:*:%s:%s\n' "$POSTGRES_USER" "$escaped" >"$secrets/pgpass"

POSTGRES_PASSWORD=$(cat "$password_file")
export POSTGRES_PASSWORD
exec docker-entrypoint.sh "$@"
