#!/bin/bash
set -e
export PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."

if ! docker compose version >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    printf 'Start Docker Desktop, wait for it to be ready, then open Start Demo again.\n'
    exit 1
fi

if ! docker compose up -d --no-build --pull never --wait --wait-timeout 45; then
    printf 'The demo could not start. Check Docker Desktop or run the rehearsal setup in README.md.\n'
    exit 1
fi

if ! docker compose exec -T analyzer python -c 'import os, sys; sys.exit(not os.getenv("TYPESAFE_API_KEY", "").strip())'; then
    printf 'Jev is disabled. Check TYPESAFE_API_KEY in the .env file at the project root. The local checks are still available.\n'
fi

printf 'Mailpit: http://localhost:8026/\nDemo controls: http://localhost:8080/demo\n'
open 'http://localhost:8026/' 'http://localhost:8080/demo'
