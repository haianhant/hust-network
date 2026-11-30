#!/usr/bin/env bash
set -euo pipefail

# Load .env if exists to export VT_API_KEY, etc.
if [ -f ".env" ]; then
  # shellcheck source=/dev/null
  export $(grep -v '^#' .env | xargs -d '\n' -I{} echo {} | sed '/^$/d')
fi

make
./resolver "$@"
