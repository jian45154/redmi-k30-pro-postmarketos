#!/usr/bin/env bash
# Host-only: package the validated M-r8 boot shim and a RAM-only payload.
set -euo pipefail
[[ $# == 4 ]] || { echo "Usage: $0 KIT LINUX_7_3_7_SOURCE V46_BOOT_REFERENCE NEW_OUTPUT" >&2; exit 2; }
export LC_ALL=C
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
kit=$(realpath -e "$1")
kernel_source=$(realpath -e "$2")
reference=$(realpath -e "$3")
mkdir -- "$4"
out=$(realpath -e "$4")
(cd "$kit" && sha256sum -c SHA256SUMS)
case "$(sed -n 's/^Version: //p' "$kit/BUILD.txt")" in
    M-r8) image_name=boot-m-r8-ram-observer.img; expected_kernel=7.3.7-m-r8 ;;
    M-r9) image_name=boot-m-r9-ram-userland.img; expected_kernel=7.3.7-m-r8 ;;
    M-r10) image_name=boot-m-r10-ram-display.img; expected_kernel=7.3.7-m-r10 ;;
    *) echo "Unsupported RAM kit version" >&2; exit 2 ;;
esac
grep -Fxq "Kernel: $expected_kernel" "$kit/BUILD.txt"
printf '%s  %s\n' 2a455dc69acb80ed973477a5cc3db3b3f0da8f7e4276831609695a3d7933eb04 "$reference" |
    sha256sum -c -

unpack_bootimg --boot_img "$reference" --out "$out/reference" > "$out/reference-header.txt"
grep -Fxq 'xiaomi,lmi qcom,sm8250' \
    <(fdtget "$kit/sm8250-xiaomi-lmi-observer.dtb" / compatible)
bash "$script_dir/lib/m-r8-boot/build-shim.sh" "$kit/Image" \
    "$kit/sm8250-xiaomi-lmi-observer.dtb" "$kit/linux7-cmdline.bin" \
    "$kernel_source/scripts/dtc/libfdt" "$out/shim"
mkbootimg --header_version 2 --pagesize 4096 \
    --base 0 --kernel_offset 0x8000 --ramdisk_offset 0x1000000 \
    --tags_offset 0x100 --second_offset 0 --dtb_offset 0x1f00000 \
    --kernel "$out/shim/shim.Image" --ramdisk "$kit/initramfs-linux7.cpio.gz" \
    --dtb "$out/reference/dtb" --cmdline 'androidboot.hardware=qcom androidboot.usbcontroller=a600000.dwc3' \
    --output "$out/$image_name"

image="$out/$image_name"
if (( $(stat -c %s "$image") >= 134217728 )); then
    echo "Container exceeds recorded lmi boot partition size" >&2
    exit 1
fi
unpack_bootimg --boot_img "$image" --out "$out/readback" > "$out/header.txt"
cmp "$out/readback/kernel" "$out/shim/shim.Image"
cmp "$out/readback/ramdisk" "$kit/initramfs-linux7.cpio.gz"
cmp "$out/readback/dtb" "$out/reference/dtb"
(
    cd "$out"
    sha256sum "$image_name" > SHA256SUMS
    sha256sum -c SHA256SUMS
)
