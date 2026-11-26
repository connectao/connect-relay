#!/bin/sh
set -eu

DB_PATH="${SQLITE_PATH:-/data/relay.db}"

if [ "$(id -u)" = "0" ]; then
  if [ -n "$DB_PATH" ] && [ "$DB_PATH" != ":memory:" ]; then
    DB_DIR="$(dirname "$DB_PATH")"
    if [ -n "$DB_DIR" ] && [ "$DB_DIR" != "/" ] && [ "$DB_DIR" != "." ]; then
      mkdir -p "$DB_DIR"
      chown -R node:node "$DB_DIR"
    fi
  fi
  exec su-exec node "$@"
fi

exec "$@"
