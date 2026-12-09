#!/usr/bin/env bash
# Build the M-r10 display kernel on the accepted M-r8 board tree.
#
# Inputs: the M-r8 work directory (its inputs/ cache), the accepted M-r9 kit
# (initramfs) and a new work directory. The kernel and DTB are rebuilt; the
# userspace bytes are carried over unchanged to isolate the display change.
set -euo pipefail
export LC_ALL=C

[[ $# == 3 ]] || { echo "Usage: $0 M_R8_WORK M_R9_KIT NEW_DIR" >&2; exit 2; }

for tool in tar xz patch make aarch64-linux-gnu-gcc aarch64-linux-gnu-ld \
    fdtget mkbootimg unpack_bootimg qemu-aarch64 python3; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
done

m_r8=$(realpath -e "$1")
m_r9=$(realpath -e "$2")
mkdir -- "$3"
work=$(realpath -e "$3")
lib=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/lib/m-r10-display" && pwd)
reference=bc7e569c0237226ae53238a80fcc4f45704582dc
kernel=linux-7.3.7.tar.xz
dts=sm8250-xiaomi-lmi-observer

if [[ ! -d "$m_r8/inputs" ]]; then
    echo "Missing M-r8 input cache: $m_r8/inputs" >&2
    exit 2
fi
if [[ ! -f "$m_r9/BUILD.txt" || ! -f "$m_r9/initramfs-linux7.cpio.gz" ]]; then
    echo "Not an M-r9 kit: $m_r9" >&2
    exit 2
fi
(cd "$lib" && sha256sum -c SHA256SUMS)
(cd "$m_r9" && grep -E '  initramfs-linux7.cpio.gz$' SHA256SUMS | sha256sum -c -)

printf '%s  %s\n' \
    c4cbb90c12f90d59e49320b9ab0b5e7b7de0c15dd56ede5bc0c81ba16b30e59d "$kernel" \
    87e0f8deb1d591e11b3507ea38e36ccb0a5d785b5f7d775c856346fe420d0042 "$dts.dts" \
    4223b5d50414981b0f7d1ade2b74f82e685fc69187938ac62d665fd8d04b2259 observer-tested.config |
    (cd "$m_r8/inputs" && sha256sum -c -)

tar -xf "$m_r8/inputs/$kernel" -C "$work"
source="$work/linux-7.3.7"
cp "$m_r8/inputs/$dts.dts" "$source/arch/arm64/boot/dts/qcom/"
patch --batch --fuzz=0 -p1 -d "$source" < "$lib/0001-lmi-observer-display.patch"
cp "$lib/panel-samsung-ams667uu01.c" "$source/drivers/gpu/drm/panel/"
patch --batch --fuzz=0 -p1 -d "$source" < "$lib/0002-panel-ams667uu01-kconfig.patch"

build="$work/build"
mkdir "$build"
cp "$m_r8/inputs/observer-tested.config" "$build/.config"
"$source/scripts/config" --file "$build/.config" \
    --set-str LOCALVERSION -m-r10 --disable LOCALVERSION_AUTO
while IFS= read -r line; do
    case "$line" in
        ''|'#'*) continue ;;
        CONFIG_*=y)
            symbol=${line#CONFIG_}
            "$source/scripts/config" --file "$build/.config" --enable "${symbol%=y}"
            ;;
        CONFIG_*=n)
            symbol=${line#CONFIG_}
            "$source/scripts/config" --file "$build/.config" --disable "${symbol%=n}"
            ;;
        *) echo "Unsupported fragment line: $line" >&2; exit 2 ;;
    esac
done < "$lib/display.fragment"

export KBUILD_BUILD_USER=lmi KBUILD_BUILD_HOST=display KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP='Wed Dec 9 00:00:00 UTC 2026'
kmake=(make -C "$source" O="$build" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-)
"${kmake[@]}" olddefconfig > "$work/config-build.log" 2>&1

grep -Fxq '# CONFIG_MODULES is not set' "$build/.config"
for symbol in DRM DRM_FBDEV_EMULATION DRM_MSM DRM_MSM_KMS DRM_MSM_DPU \
    DRM_MSM_MDSS DRM_MSM_DSI DRM_MSM_DSI_7NM_PHY \
    DRM_PANEL_SAMSUNG_AMS667UU01 BACKLIGHT_CLASS_DEVICE FRAMEBUFFER_CONSOLE \
    DRM_MIPI_DSI DRM_KMS_HELPER QCOM_LLCC; do
    grep -Fxq "CONFIG_$symbol=y" "$build/.config" || {
        echo "Missing CONFIG_$symbol=y" >&2
        exit 1
    }
done

"${kmake[@]}" -j"${JOBS:-$(nproc)}" "qcom/$dts.dtb" Image \
    > "$work/kernel-build.log" 2>&1
grep -Fxq 7.3.7-m-r10 "$build/include/config/kernel.release"

boot="$build/arch/arm64/boot"
dtb="$boot/dts/qcom/$dts.dtb"
display='/soc@0/display-subsystem@ae00000'
dsi="$display/dsi@ae94000"
phy="$display/phy@ae94400"
panel="$dsi/panel@0"
for node in "$display" "$dsi" "$phy"; do
    [[ $(fdtget "$dtb" "$node" status) == okay ]] || {
        echo "Display node not enabled: $node" >&2
        exit 1
    }
done
[[ $(fdtget "$dtb" "$panel" compatible) == xiaomi,lmi-ams667uu01 ]]
[[ $(fdtget -t u "$dtb" "$dsi/ports/port@1/endpoint" data-lanes) == "0 1 2 3" ]]
[[ $(fdtget -t u "$dtb" "$panel" reset-gpios | awk '{print $(NF-1), $NF}') == "46 1" ]]
[[ $(fdtget "$dtb" / compatible) == 'xiaomi,lmi qcom,sm8250' ]]
[[ $(fdtget "$dtb" /soc@0/usb@a6f8800/usb@a600000 dr_mode) == peripheral ]]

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
cp "$boot/Image" "$dtb" "$kit/"
cp "$build/.config" "$kit/kernel.config"
cp "$m_r9/initramfs-linux7.cpio.gz" "$kit/"
printf '%s\0' 'console=ttyMSM0,115200n8 console=tty0 loglevel=8 ignore_loglevel printk.devkmsg=on initcall_debug' \
    > "$kit/linux7-cmdline.bin"
(
    cd "$kit"
    printf 'Version: M-r10\nKernel: 7.3.7-m-r10\nUserspace: M-r9 initramfs (postmarketOS v26.06, OpenRC)\nDisplay: SM8250 MDSS/DPU + DSI0 + 7 nm PHY + AMS667UU01\nReference: %s\nScope: host-built display kernel; handset untested\n' \
        "$reference" > BUILD.txt
    aarch64-linux-gnu-gcc --version | sed -n '1p' >> BUILD.txt
    aarch64-linux-gnu-ld --version | sed -n '1p' >> BUILD.txt
    printf 'DTS patch SHA-256: %s\n' "$(sha256sum < "$lib/0001-lmi-observer-display.patch" | cut -d ' ' -f1)" >> BUILD.txt
    printf 'Panel patch SHA-256: %s\n' "$(sha256sum < "$lib/0002-panel-ams667uu01-kconfig.patch" | cut -d ' ' -f1)" >> BUILD.txt
    printf 'Panel driver SHA-256: %s\n' "$(sha256sum < "$lib/panel-samsung-ams667uu01.c" | cut -d ' ' -f1)" >> BUILD.txt
    sha256sum BUILD.txt Image "$dts.dtb" initramfs-linux7.cpio.gz \
        kernel.config linux7-cmdline.bin > SHA256SUMS
    sha256sum -c SHA256SUMS
)
printf 'M-r10 host artifacts: %s\n' "$kit"
