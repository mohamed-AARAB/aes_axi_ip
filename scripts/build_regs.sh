#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

echo "Running RgGen for aes_axi..."

rggen -c ../registers/config.yml \
      --plugin rggen-vhdl \
      --plugin rggen-c-header \
      --output ../rtl/generated \
      ../registers/aes_axi.yml

mkdir -p ../sw/generated
cp ../rtl/generated/*.h ../sw/generated/
echo "RgGen generation complete."
