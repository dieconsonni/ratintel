#!/usr/bin/env bash
# Generic dump ingester: label + one or more files/folders.
# usage: ./ingest.sh "Facebook Italy" ~/dumps/0.txt ~/dumps/1.txt
set -u
cd "$(dirname "$0")"
label=${1:?usage: ./ingest.sh LABEL PATH [PATH...]}
shift
for target in "$@"; do
    python3 ratintel.py local ingest "$target" --source "$label" \
        --max-gb "${MAX_GB:-18}" --no-color
done
