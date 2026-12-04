#!/bin/bash
set -e
export PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."

docker compose stop
printf 'Demo stopped. Mailpit messages and analysis reports are saved.\n'
