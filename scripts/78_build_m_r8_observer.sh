#!/usr/bin/env bash
# Build the M-r8 RAM observer components on the host.
set -euo pipefail
export LC_ALL=C

if [[ $# -ne 2 ]]; then
    echo "Usage: bash $0 INPUT_CACHE NEW_WORK_DIR" >&2
    exit 2
fi

for tool in curl sha256sum tar xz patch make aarch64-linux-gnu-gcc \
    aarch64-linux-gnu-ld fdtget cpio gzip qemu-aarch64 python3; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
done

mkdir -p -- "$1"
cache=$(realpath -- "$1")
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
init_patch="$script_dir/lib/m-r8-observer-init.patch"
mkdir -- "$2"
work=$(realpath -- "$2")
reference=bc7e569c0237226ae53238a80fcc4f45704582dc
reference_url="https://raw.githubusercontent.com/electropica/xiaomi-lmi-linux-port/$reference/kernel/experimental/linux7"
kernel=linux-7.3.7.tar.xz
dts=sm8250-xiaomi-lmi-observer
busybox=busybox-static-1.37.0-r32.apk

fetch() {
    local name=$1 hash=$2 url=$3
    local input="$work/inputs/$name"
    if [[ -f "$cache/$name" ]]; then
        cp -- "$cache/$name" "$input"
    else
        curl -fsSL --retry 3 -o "$input" "$url"
    fi
    printf '%s  %s\n' "$hash" "$name" >> "$work/inputs/SHA256SUMS"
    (cd "$work/inputs" && printf '%s  %s\n' "$hash" "$name" | sha256sum -c -)
    if [[ ! -e "$cache/$name" ]]; then
        cp -n -- "$input" "$cache/$name"
    fi
}

mkdir "$work/inputs" "$work/build" "$work/initramfs"
fetch "$kernel" c4cbb90c12f90d59e49320b9ab0b5e7b7de0c15dd56ede5bc0c81ba16b30e59d \
    "https://cdn.kernel.org/pub/linux/kernel/v7.x/$kernel"
fetch "$dts.dts" 87e0f8deb1d591e11b3507ea38e36ccb0a5d785b5f7d775c856346fe420d0042 \
    "$reference_url/dts/$dts.dts"
fetch observer-tested.config 4223b5d50414981b0f7d1ade2b74f82e685fc69187938ac62d665fd8d04b2259 \
    "$reference_url/configs/observer-tested.config"
fetch observer-init 69c6320de4fe9994bd659dc8eacfe1c0d8e4b8b5518fdf44329b9212613c6e36 \
    "$reference_url/initramfs/init"
fetch "$busybox" 677be92640c267bb276d96701dbda9c771fcfea7a08a8b7b43d3b2c67e520834 \
    "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/$busybox"

root="$work/initramfs"
mkdir "$root"/{bin,dev,proc,run,sys}
tar --warning=no-unknown-keyword -xOzf "$work/inputs/$busybox" bin/busybox.static > "$root/bin/busybox"
chmod 0755 "$root/bin/busybox"
patch --batch --fuzz=0 -o "$root/init" "$work/inputs/observer-init" "$init_patch"
chmod 0755 "$root/init"
qemu-aarch64 "$root/bin/busybox" sh -n "$root/init"
qemu-aarch64 "$root/bin/busybox" --list > "$work/busybox-applets.txt"
for applet in basename cat cut dmesg grep head ip ln ls mkdir mount nc printf sh sleep tail tr uname; do
    grep -Fxq "$applet" "$work/busybox-applets.txt"
    ln -s busybox "$root/bin/$applet"
done
nc_help=$(qemu-aarch64 "$root/bin/busybox" nc --help 2>&1)
for option in -l -s -p -w; do
    grep -Fq -- "$option" <<<"$nc_help"
done
find "$root" -exec touch -h -d @0 {} +
(cd "$root" && find . -print0 | sort -z | cpio --quiet --null -o -H newc --reproducible --owner=0:0 | gzip -n -9) \
    > "$work/initramfs-linux7.cpio.gz"
gzip -dc "$work/initramfs-linux7.cpio.gz" | cpio --quiet -it > "$work/initramfs-contents.txt"
grep -Fxq init "$work/initramfs-contents.txt"
grep -Fxq bin/busybox "$work/initramfs-contents.txt"

tar -xf "$work/inputs/$kernel" -C "$work"
source="$work/linux-7.3.7"
build="$work/build"
cp "$work/inputs/$dts.dts" "$source/arch/arm64/boot/dts/qcom/"
cp "$work/inputs/observer-tested.config" "$build/.config"
"$source/scripts/config" --file "$build/.config" --set-str LOCALVERSION -m-r8 --disable LOCALVERSION_AUTO
export KBUILD_BUILD_USER=lmi KBUILD_BUILD_HOST=observer KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP='Tue Dec 8 00:00:00 UTC 2026'
kmake=(make -C "$source" O="$build" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-)
"${kmake[@]}" olddefconfig > "$work/config-build.log" 2>&1
for symbol in BLK_DEV_INITRD RD_GZIP DEVTMPFS PROC_FS SYSFS TMPFS CONFIGFS_FS \
    SERIAL_QCOM_GENI_CONSOLE PINCTRL_SM8250 QCOM_RPMH REGULATOR_QCOM_RPMH \
    USB_DWC3 USB_DWC3_QCOM USB_CONFIGFS_RNDIS PHY_QCOM_USB_SNPS_FEMTO_V2 PSTORE_RAM; do
    grep -Fxq "CONFIG_$symbol=y" "$build/.config" || { echo "Missing CONFIG_$symbol=y" >&2; exit 1; }
done
"${kmake[@]}" -j"${JOBS:-$(nproc)}" "qcom/$dts.dtb" Image > "$work/kernel-build.log" 2>&1
grep -Fxq 7.3.7-m-r8 "$build/include/config/kernel.release"
boot="$build/arch/arm64/boot"
dtb="$boot/dts/qcom/$dts.dtb"
[[ $(fdtget "$dtb" / compatible) == "xiaomi,lmi qcom,sm8250" ]]
[[ $(fdtget "$dtb" /soc@0/usb@a6f8800/usb@a600000 dr_mode) == peripheral ]]
[[ $(fdtget -t u "$dtb" /soc@0/pinctrl@f100000 gpio-reserved-ranges) == "28 4 40 4" ]]
[[ $(fdtget "$dtb" /reserved-memory/ramoops@b0000000 compatible) == ramoops ]]
python3 - "$boot/Image" <<'PY'
import struct
import sys
from pathlib import Path

image = Path(sys.argv[1])
with image.open("rb") as stream:
    header = stream.read(64)
if len(header) != 64 or header[56:60] != b"ARM\x64":
    raise SystemExit("Invalid ARM64 Image magic")
text_offset, runtime_size = struct.unpack_from("<QQ", header, 8)
if not 0 < image.stat().st_size <= 64 * 1024 * 1024 or runtime_size < image.stat().st_size:
    raise SystemExit("Invalid or oversized ARM64 Image")
print(f"ARM64 Image: file={image.stat().st_size}, runtime={runtime_size}, text_offset={text_offset:#x}")
PY

kit="$work/kit"
mkdir "$kit"
cp "$boot/Image" "$dtb" "$work/initramfs-linux7.cpio.gz" "$kit/"
cp "$build/.config" "$kit/kernel.config"
printf '%s\0' 'console=ttyMSM0,115200n8 loglevel=8 ignore_loglevel printk.devkmsg=on initcall_debug' > "$kit/linux7-cmdline.bin"
(
    cd "$kit"
    printf 'Version: M-r8\nKernel: 7.3.7-m-r8\nReference: %s\nScope: host-built observer components; no Android boot container; hardware untested\n' \
        "$reference" > BUILD.txt
    aarch64-linux-gnu-gcc --version | sed -n '1p' >> BUILD.txt
    aarch64-linux-gnu-ld --version | sed -n '1p' >> BUILD.txt
    printf 'Local init patch SHA-256: %s\n' "$(sha256sum < "$init_patch" | cut -d ' ' -f1)" >> BUILD.txt
    sha256sum BUILD.txt Image "$dts.dtb" initramfs-linux7.cpio.gz kernel.config linux7-cmdline.bin > SHA256SUMS
    sha256sum -c SHA256SUMS
)
printf 'M-r8 host artifacts: %s\n' "$kit"
