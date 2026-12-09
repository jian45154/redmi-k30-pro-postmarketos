# Mainline Track (`M-rNN`)

## Identity

- Canonical version label: `M-rNN`.
- Legacy file label: `rNN`, `mainline-rNN`, or `copydown-rNN`.
- Kernel/package source: external SM8250 mainline overlay imported under
  `artifacts/mainline-pmaports/`.
- Package roots:
  - `artifacts/mainline-pmaports/device-xiaomi-lmi/`
  - `artifacts/mainline-pmaports/firmware-xiaomi-lmi/`
  - `artifacts/mainline-pmaports/linux-postmarketos-qcom-sm8250-lmi/`
- Primary boot strategy: copydown boot image that presents an ABL-compatible
  outer image and passes a runtime mainline DTB.
- Persistent test gate: governance-v4 hash-bound profile authorization, an
  exact one-shot claim, and executor-side device verification.

## Distinctive Features

- Intended long-term path for mainline SM8250 hardware support.
- Uses Linux 6.19 based artifacts in the imported overlay work.
- Uses a pinned Linux 7.3.7 source archive and a minimal board tree for the `M-r8` observer.
- Separates host-side candidate generation from hardware writes.
- Uses `scripts/bringup_loop.py` as the single governance authority; the
  retired M-r6/M-r7 helper chain remains only in dated evidence.
- Treats failed USB/SSH after boot as an early kernel/initramfs visibility
  problem, not as a rootfs or firewall problem.

## Progress

| Version | Feature / change | Evidence | Status |
| --- | --- | --- | --- |
| `M-r5` | No-EFI-stub 48-bit mainline build plus copydown boot image. | `docs/lmi-mainline-overlay-build-20260623.md` | Built and machine-verified; not hardware-verified. |
| `M-r6` | Boot-critical DTS memory/reserved-region experiment and release bundle. | `docs/release/lmi-r6-bootmem-release-manifest-20260624.md`; `docs/release/lmi-r6-rootfs-write-result-20260624.md`; `docs/release/lmi-r6-boot-write-result-20260624.md`; `docs/release/lmi-r6-post-reboot-result-20260624.md` | Rootfs and boot writes succeeded; reboot stuck at Redmi logo with no observable USB/ADB/telnet/SSH. |
| `M-r7` | Early-debug boot-only image with stronger printk/ramoops/debug settings. | `docs/release/lmi-r7-earlydebug-build-result-20260624.md` | Boot-only write succeeded; reboot again stuck at Redmi logo with no observable interface; rollback restored recovery path. |
| `M-r8` | Linux 7.3.7 RAM observer with an explicit lmi DTB and USB journal. | [Build and acceptance record](../release/lmi-m-r8-observer-20261208.md) | One temporary handset boot reached `/init` and returned the USB journal. |
| `M-r9` | RAM-only postmarketOS v26.06 / OpenRC userspace on the unchanged M-r8 kernel and boot shim. | [Build and acceptance record](../release/lmi-m-r9-ram-userland-20261209.md) | QEMU and one temporary handset boot reached OpenRC `default`; handset USB journal confirms the result. |
| `M-r10` | Mainline MDSS/DPU, DSI0, 7 nm PHY and AMS667UU01 panel on the M-r8 boot chain, with the M-r9 userland unchanged. | [Build and acceptance record](../release/lmi-m-r10-display-20261209.md) | QEMU and one temporary handset boot initialized fb0/msmdrmfb; the operator saw boot text instead of the white/black-line pattern. |

## Current Mainline State

The downstream track remains the working postmarketOS system.
`M-r6` and `M-r7` did not reach an observable initramfs; `M-r8` crossed that
boundary in one temporary trial, `M-r9` reached postmarketOS OpenRC from a
RAM root, and `M-r10` took over the panel through mainline DRM. A
disk-backed mainline rootfs and persistent boot have not been validated.

## Open Work

- Recover or collect earlier boot evidence before another mainline write.
- Use v4 `preflight` and executor-side identity checks before any future write.
- Avoid rewriting rootfs unless new evidence proves the existing rootfs image is
  wrong.
- Keep `super`, `dtbo`, `vbmeta`, `persist`, modem/EFS, calibration,
  `vendor_boot`, `init_boot`, and bootloader lock state out of this route.

## Safety Boundary

Every hardware-state change in this track requires a fresh v4 experiment and
one-shot claim. Persistent writes additionally require an owner-entered,
hash-bound profile authorization. The recorded `M-r7` rollback changed the
visible device behavior from persistent Redmi logo to recovery screen, so
recovery appears available but must not be treated as guaranteed.
