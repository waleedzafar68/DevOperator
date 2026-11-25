#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for service in frontend backend postgres redis; do
    mapfile -t ids < <(docker ps -aq --no-trunc --filter label=com.docker.compose.project=noodleflow --filter "label=com.docker.compose.service=$service")
    if [[ ${#ids[@]} != 1 ]]; then
        echo "Expected one noodleflow/$service container. Found ${#ids[@]}." >&2
        exit 1
    fi
    id=${ids[0]}
    path=$(docker inspect --format '{{.LogPath}}' "$id")
    if [[ ! "$id" =~ ^[0-9a-f]{64}$ || "$path" != /*/"$id"/"$id"-json.log ]]; then
        echo "Expected an absolute Docker json-file log path for $service." >&2
        exit 1
    fi
    export "${service^^}_LOG_DIR=${path%/*}"
done
docker compose config --quiet
docker compose up -d
