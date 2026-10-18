#!/usr/bin/env bash
set -eu

remote=${1:-${NETSPLAIN_REMOTE:-}}
remote_dir=${2:-${NETSPLAIN_REMOTE_DIR:-}}
if [[ $# -gt 2 || -z $remote || -z $remote_dir ]]; then
    echo "Usage: deploy_remote_server.sh USER@HOST DIRECTORY" >&2
    exit 2
fi
# scp and ssh both pass the destination through a remote shell.
destination_pattern='^([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?([a-zA-Z0-9_][a-zA-Z0-9_.-]*|\[[a-fA-F0-9:.]+(%[a-zA-Z0-9_.-]+)?\])$'
if [[ ! $remote =~ $destination_pattern || $remote_dir == -* || ! $remote_dir =~ ^[a-zA-Z0-9_./-]+$ ]]; then
    echo "Invalid SSH destination or remote directory" >&2
    exit 2
fi
cd -- "$(dirname -- "$0")"
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
go build -o "$build_dir/netsplain" ./cmd/netsplain
ssh -- "$remote" 'sudo pkill -TERM -x netsplain || true'
scp -- "$build_dir/netsplain" "$remote:${remote_dir%/}/"
