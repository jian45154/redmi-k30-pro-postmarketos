# M-r10 — display takeover on the M-r8 boot chain

`M-r10` tests whether the accepted M-r8 kernel and boot shim can hand the
panel to the mainline DRM stack, instead of leaving the bootloader's
white/black-line output on screen. The [M-r9 RAM userland](lmi-m-r9-ram-userland-20261209.md)
initramfs is carried over byte-for-byte; only the kernel, its DTB and the
added `console=tty0` command line differ.

## What changed

- `scripts/81_build_m-r10_display.sh` rebuilds Linux 7.3.7 from the pinned
  M-r8 source archive with the same lmi board tree.
- `scripts/lib/m-r10-display/display.fragment` adds `CONFIG_DRM`,
  `CONFIG_DRM_MSM`, DPU, DSI0, the 7 nm DSI PHY, framebuffer emulation and
  the panel driver. It also disables modules, because DRM_MSM selects
  promptless tristate symbols that would otherwise stay modular and never
  load from this initramfs.
- `scripts/lib/m-r10-display/0001-lmi-observer-display.patch` enables the
  upstream MDSS/DPU and DSI0 nodes, adds the 1.2 V DSI rail, the 1.88 V panel
  IO rail and the 3.0 V VCI rail, and describes the lmi AMS667UU01 panel on
  reset GPIO 46.
- `scripts/lib/m-r10-display/panel-samsung-ams667uu01.c` and its Kconfig /
  Makefile patch add the panel driver. The driver and the display symbol set
  come from electropica/xiaomi-lmi-linux-port revision
  `bc7e569c0237226ae53238a80fcc4f45704582dc`, re-validated against the
  7.3.7 tree.

The GPU node remains disabled. The accepted M-r8 tree does not enable the
Adreno 650, and no a650 firmware is present; the journal reports
`no GPU device was found`, which is the intended display-only configuration.

## Host verification

Two checks ran before the handset:

1. The raw M-r10 `Image` plus the unchanged M-r9 initramfs booted in QEMU
   `virt`, reached `M-r9 postmarketOS v26.06 OpenRC default reached` and
   printed `observer ready; staying alive`.
2. The packed Android container was unpacked by `scripts/79_pack_m_r8_ramboot.sh`;
   the readback kernel, ramdisk and DTB matched the inputs. A separate QEMU
   `virt` shim using the same M-r10 `Image` reached the same OpenRC marker.

Artifact: `.work/m-r10-ramboot/boot-m-r10-ram-display.img`
(66,408,448 bytes), SHA-256
`62b30f08951f6df892ba4082c06d2bd21dffa6b1f67b912963e41cf3c01df922`.

## Handset acceptance — 9 December

The authorized one-shot RAM boot transferred the image at 4,304 mV. The
phone re-enumerated as `1d6b:0104`; the USB journal returned 127,091 bytes
with kernel `7.3.7-m-r10`, the M-r9 OpenRC marker and `observer ready`. The
same journal records:

```text
msm_dpu ae01000.display-controller: bound ae94000.dsi (ops dsi_ops)
[drm] Initialized msm 1.13.0 for ae01000.display-controller on minor 0
Console: switching to colour frame buffer device 135x150
msm_dpu ae01000.display-controller: [drm] fb0: msmdrmfb frame buffer device
probe of ae94000.dsi.0 with driver panel-samsung-ams667uu01 returned 0
```

The operator confirmed boot text on the panel and reported that the white
background with black vertical lines was gone. This is the first verified
mainline display takeover on this handset in this track.

One transient warning appeared while the DSI PHY was still being reprobed:
`DSI PLL(0) lock failed` once, followed by successful PHY, DSI and panel
probes. No panic, BUG or RCU stall is present. The warning is retained as a
known follow-up item, not hidden.

[Redacted handset evidence](../../logs/m-r10-first-display-ramboot-20261209.redacted.txt).

## Limits

This is a RAM-only diagnostic boot. It does not mount or write userdata,
does not install a disk-backed rootfs, and does not validate persistent boot,
touch, Wi-Fi, Bluetooth, audio, cameras, suspend or battery behavior. GPU
acceleration is not qualified and no proprietary firmware was added. The
display result covers one temporary boot; long-duration stability is still
open.
