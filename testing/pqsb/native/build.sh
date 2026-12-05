#!/bin/sh
# Development-only host library; --arm also checks Cortex-M4 compilation.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in
    '') arm=0 ;;
    --arm) arm=1 ;;
    *) echo 'usage: build.sh [--arm]' >&2; exit 2 ;;
esac
CIFRA=../../../external/libngu/libs/cifra/src
expected=90f763141b7930609f1888e118064df4e836ecc8
actual=$(git -C "$CIFRA/.." rev-parse HEAD)
if [ "$actual" != "$expected" ]; then
    echo "cifra commit mismatch: expected $expected, found $actual" >&2
    exit 1
fi
if [ -n "$(git -C "$CIFRA/.." status --porcelain --untracked-files=no)" ]; then
    echo 'cifra has modified tracked files' >&2
    exit 1
fi
mkdir -p build
case "$(uname -s)" in
    Darwin) extension=dylib; link=-dynamiclib ;;
    Linux) extension=so; link=-shared ;;
    *) echo 'host build supports Linux or macOS' >&2; exit 1 ;;
esac
"${CC:-cc}" -O3 -std=gnu99 -Wall -Wextra -Werror -fPIC "$link" \
    -I"$CIFRA" -I"$CIFRA/ext" predicate.c "$CIFRA/sha256.c" "$CIFRA/blockwise.c" \
    -o "build/libprototype.$extension"
if [ "$arm" -eq 1 ]; then
    for source in predicate.c "$CIFRA/sha256.c" "$CIFRA/blockwise.c"; do
        arm-none-eabi-gcc -Os -mcpu=cortex-m4 -mthumb -std=gnu99 -Wall -Wextra -Werror \
            -fstack-usage -ffunction-sections -fdata-sections -I"$CIFRA" -I"$CIFRA/ext" \
            -c "$source" -o "build/$(basename "$source" .c).o"
    done
    arm-none-eabi-size build/*.o
fi
