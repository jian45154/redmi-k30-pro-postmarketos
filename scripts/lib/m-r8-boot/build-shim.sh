#!/usr/bin/env bash
set -euo pipefail
[[ $# == 5 ]] || { echo "Usage: $0 KERNEL DTB CMDLINE LIBFDT NEW_DIR" >&2; exit 2; }
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
kernel=$(realpath -e "$1")
dtb=$(realpath -e "$2")
cmdline=$(realpath -e "$3")
libfdt=$(realpath -e "$4")
mkdir -- "$5"
cd -- "$5"
runtime=$(python3 - "$kernel" "$dtb" "$cmdline" <<'PY'
import struct
import sys
from pathlib import Path

image, dtb, cmdline = map(Path, sys.argv[1:])
with image.open("rb") as f:
    header = f.read(64)
assert header[56:60] == b"ARMd", "not an ARM64 Image"
offset, runtime, flags = struct.unpack_from("<QQQ", header, 8)
assert offset == 0 and flags == 0xa, "unsupported ARM64 placement or flags"
assert image.stat().st_size <= runtime <= 64 * 1024**2, "invalid kernel extent"
assert 0 < dtb.stat().st_size < 256 * 1024, "invalid DTB size"
args = cmdline.read_bytes()
assert 1 < len(args) <= 512 and args.endswith(b"\0") and b"\0" not in args[:-1]
print(runtime)
PY
)
cross=aarch64-linux-gnu-
flags=(-Os -U_FORTIFY_SOURCE -ffreestanding -fno-builtin -fno-pic -fno-pie -fno-stack-protector
    -mgeneral-regs-only -ffunction-sections -fdata-sections)
"${cross}gcc" "${flags[@]}" -DBOARD_DTB="\"$dtb\"" -DBOOT_ARGS="\"$cmdline\"" \
    -DKERNEL_IMAGE="\"$kernel\"" -c "$src/entry.S" -o entry.o
for source in "$src/tree.c" "$src/string.c" "$libfdt"/fdt{,_ro,_rw,_addresses,_wip}.c; do
    "${cross}gcc" "${flags[@]}" -I "$libfdt" -c "$source" -o "$(basename "${source%.c}").o"
done
"${cross}ld" --gc-sections -T "$src/layout.ld" --defsym "kernel_runtime=$runtime" \
    -o shim.elf entry.o tree.o string.o fdt*.o
"${cross}objcopy" -O binary shim.elf shim.Image
python3 - "$kernel" "$runtime" <<'PY'
import struct
import sys
from pathlib import Path

kernel = Path(sys.argv[1]).read_bytes()
runtime = int(sys.argv[2])
outer = Path("shim.Image").read_bytes()
start = 0x180000
assert outer[56:60] == b"ARMd"
assert struct.unpack_from("<QQQ", outer, 8) == (0x80000, len(outer), 0xa)
assert len(outer) == start + runtime
assert outer[start:start + len(kernel)] == kernel
assert not any(outer[start + len(kernel):])
PY
