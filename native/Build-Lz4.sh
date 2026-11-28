#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    echo "This script requires Linux x64." >&2
    exit 1
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-"$source_dir/../src/ASCF/runtimes/linux-x64/native"}
library=libascf_lz4_v1_10_0.so
mkdir -p -- "$output_dir"
"${CC:-cc}" -O3 -DNDEBUG -fPIC -shared -march=x86-64 -Wl,-Bsymbolic-functions,-z,defs,-s \
    "$source_dir/lz4/lz4.c" "$source_dir/lz4/lz4hc.c" -o "$output_dir/$library"
