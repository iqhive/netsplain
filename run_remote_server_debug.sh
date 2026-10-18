#!/usr/bin/env bash
set -eu

remote=${1:-${NETSPLAIN_REMOTE:-}}
remote_dir=${2:-${NETSPLAIN_REMOTE_DIR:-}}
if [[ $# -gt 2 || -z $remote || -z $remote_dir ]]; then
    echo "Usage: run_remote_server_debug.sh USER@HOST DIRECTORY" >&2
    exit 2
fi
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
"$script_dir/deploy_remote_server.sh" "$remote" "$remote_dir"
ssh -- "$remote" "sudo -- '${remote_dir%/}/netsplain' --server --verbose"
