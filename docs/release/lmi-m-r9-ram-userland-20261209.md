# M-r9 — postmarketOS v26.06 RAM userland

`M-r9` tests whether the [M-r8 boot chain](lmi-m-r8-observer-20261208.md)
can hand off to a postmarketOS userland. The kernel still reports
`7.3.7-m-r8`: the kernel, lmi DTB, command line, boot shim and outer header
DTB are byte-identical to the M-r8 handset trial. The initramfs is the
changed payload.

## Build and verification

The RAM root uses a fresh closure of 14 packages from the signed
postmarketOS v26.06 and Alpine v3.24 repository indexes. It does not copy an
installed device rootfs. `scripts/lib/m-r9-userland/packages.SHA256SUMS` pins
both index files and every APK. The locally captured package cache and
public verification keys are under `.work/m-r9-stable/`; the recipe installs
from that snapshot with APK network access and install hooks disabled.

```sh
bash scripts/80_build_m_r9_ram_userland.sh .work/m-r8-observer/kit \
  "$HOME/.local/var/pmbootstrap/apk.static" .work/m-r9-stable/cache \
  .work/m-r9-stable/keys .work/m-r9-rebuild
bash scripts/79_pack_m_r8_ramboot.sh .work/m-r9-rebuild/kit \
  .work/m-r8-observer/linux-7.3.7 /path/to/v46-reference.img \
  .work/m-r9-container-rebuild
```

Two separate offline builds produced identical compressed initramfs bytes.
The Android container was unpacked and its payloads compared by the packer.
The final ramdisk, extracted from the Android container, passed a QEMU
`virt` boot through the aligned shim: BusyBox init started OpenRC 0.63.2,
the sole enabled service reported `M-r9 postmarketOS v26.06 OpenRC default
reached`, and the observer entered its running loop. OpenRC emitted
dependency-cache warnings for the packaged but disabled `hwdrivers` and
`machine-id` services. The virtual board does not exercise lmi USB.

Artifact: `.work/m-r9-ramboot-final/boot-m-r9-ram-userland.img`
(46,813,184 bytes), SHA-256
`aae5343a9d78f48e04b113d9cda850da6d645bec796c0254edbd2c50d2a77cd0`.

## Hardware gate

Use a new one-shot v4 experiment after device and battery preflight.
Require the live USB log to report both `7.3.7-m-r8` and the M-r9 OpenRC
marker. The test initializes only the RAM root and the read-only USB
journal. There is no rootfs disk mount, SSH/getty login, graphical session
or persistent installation in this candidate.

## Handset acceptance — 9 December

The authorized one-shot RAM boot transferred the exact image above at
4,292 mV. The phone re-enumerated as `1d6b:0104`; its USB journal returned
the expected `7.3.7-m-r8` identity, the M-r9 OpenRC default marker and the
ready marker. This confirms the RAM postmarketOS userland on the handset.

[Redacted handset evidence](../../logs/m-r9-first-ram-userland-20261209.redacted.txt).
The installed downstream system and its partitions were not changed.

### Display observation

The operator reported a white background with black vertical lines across
the screen while the phone was in the M-r9 RAM session. The current kernel
has `CONFIG_DRM` and `CONFIG_FB_SIMPLE` disabled, and the compiled DTB
disables the display subsystem and both DSI controllers. M-r9 therefore has
no configured panel handoff. The exact source of the visible pattern has
not been established; the OpenRC/USB pass does not qualify the display.

For a separate display trial, use the
[community-port display evidence](https://github.com/electropica/xiaomi-lmi-linux-port/blob/bc7e569c0237226ae53238a80fcc4f45704582dc/docs/validation/lmi-linux7-community-port-display-2026-10-27.md)
as a reference. Require both visible stable output and driver evidence for
DSI bind, MSM DRM and framebuffer registration. Preserve the observable
USB path as the fallback during that trial.

`M-r10` subsequently did that separate trial: it enabled MDSS/DPU, DSI0, the
7 nm PHY and the AMS667UU01 panel on the same boot chain. The handset then
showed boot text instead of the white/black-line pattern. See the
[M-r10 display record](lmi-m-r10-display-20261209.md).
