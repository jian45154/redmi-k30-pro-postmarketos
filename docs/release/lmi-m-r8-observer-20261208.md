# M-r8 — Linux 7.3.7 RAM observer

The first milestone is evidence that a new kernel reaches `/init` on lmi.
`M-r6` and `M-r7` stopped at the Redmi logo without observable USB or initramfs
output. `M-r8` separates early boot from storage, radio, display and userspace
work. Its initramfs has a read-only USB journal and mounts no phone filesystem.

## Review of the reference

[`electropica/xiaomi-lmi-linux-port` main at `bc7e569c`](https://github.com/electropica/xiaomi-lmi-linux-port/tree/bc7e569c0237226ae53238a80fcc4f45704582dc)
records a running 7.3.7 handset, but does not tie the complete installed
source, configuration, DTB and boot wrapper to a reproducible build. The
earlier USB-observed 7.2.12 checkpoint supplies the public observer config,
DTS and init script. The DTS retains the lmi TLMM exclusions (GPIO 28–31 and
40–43), explicit USB peripheral mode and a candidate ramoops reservation.
These are inputs to `M-r8`; the older result does not validate this build.

| Candidate | M-r8 review |
| --- | --- |
| UFS lane-clock fix [`f07317a8`](https://github.com/torvalds/linux/commit/f07317a8d57f382ec505597816271dd72ffa20c7) | Absent from pristine 7.3.7; applied without fuzz and compiled as `ufs-qcom.o` in a separate tree. Keep it as a storage/power comparison after an observable boot. The reference's gauge estimates do not establish causation. |
| GPI EE offset and FT5452 touch changes | Both apply without fuzz and the affected driver objects compile on 7.3.7. A real touch variant also needs reviewable DT wiring and bindings (`qcom,gpi-ee-offset`, the board compatible and fallback, reset polarity, supplies). Keep them out of the early-boot baseline. |
| RTC, charger wake, audio and cameras | The current handset reports mixed qualifications on different artifacts. Treat each as a separate bring-up step, tied to the exact tested kernel and DTB. In particular, previous USB wake results are not current 7.3 qualification. |

## Host build

From the repository root on an x86-64 Linux host with the AArch64 GCC/binutils
toolchain, normal kernel build dependencies (`make`, `flex`, `bison`, `bc`,
OpenSSL and ELF development headers), and `curl`, `xz`, `patch`, `dtc`,
`cpio`, `qemu-user` and Python 3:

```sh
bash scripts/78_build_m_r8_observer.sh .work/m-r8-inputs .work/m-r8-observer
```

The second path must be new. A complete cache avoids downloads; a missing
input is fetched before building. Source archives and observer inputs are
verified by SHA-256; this checks byte identity and does not verify a
distribution signing key. The recipe cross-builds `7.3.7-m-r8`, uses QEMU user mode to
check the static BusyBox applets and shell syntax, compiles the lmi DTB and
checks the ARM64 Image header. The `kit/` directory contains `Image`, the DTB,
`initramfs-linux7.cpio.gz`, the command line, resolved kernel config and a
checksum list. It is not an Android boot container or a postmarketOS system
image.

The local init patch limits the journal to the assigned USB gadget address.
It reads the RNDIS function's interface name from configfs and skips the
listener if gadget bind or address setup fails. The pinned BusyBox listener
options were exercised over host loopback.

The local kit is in `.work/m-r8-observer/kit/`. The ARM64 `Image` is
42,076,672 bytes with a declared runtime extent of 42,926,080 bytes; the
lmi DTB and compressed initramfs are 115,354 and 661,783 bytes respectively.
The 23 fixed `reserved-memory` ranges in the compiled DTB do not overlap each
other. These are static checks; the wrapper must still place the loaded
components outside the final, bootloader-adjusted reserved ranges.

The repository safety lint passed. The full release CI stopped on the
existing downstream D114 `getfattr` pin check: the installed host binary has
a different SHA-256 from the tracked lock. The lock was not changed. The
remaining P3, six-row and release-pin test suites passed when run separately
(two skips), and the release pin registry reported 56 matches.

A host with `qemu-system-aarch64` can smoke-test the kernel and initramfs
without passing the lmi DTB or attaching any hardware:

```sh
kit=.work/m-r8-observer/kit
timeout 60s qemu-system-aarch64 -machine virt -cpu cortex-a57 -m 1024 \
  -nographic -monitor none -nic none -no-reboot \
  -kernel "$kit/Image" -initrd "$kit/initramfs-linux7.cpio.gz" \
  -append 'console=ttyAMA0 rdinit=/init panic=-1'
```

The local test logged `7.3.7-m-r8`, ran `/init`, and reached
`observer ready; staying alive` without a kernel panic. It logged no UDC and
left the journal listener disabled as expected. See
`.work/m-r8-observer/qemu-virt.log`. The virtual board has no lmi USB device
controller; this result covers `/init` and its fallback, not the lmi USB path.

## Handoff gate

The older copydown shim replaced the incoming DTB without preserving ABL's
initrd bounds. The new shim keeps the outer `0x80000` offset and the V46
Android v2 header layout and header DTB. It places the inner `Image` at the
next 2 MiB boundary, keeps its full declared runtime extent, and copies the
incoming RAM map, reservations and initrd bounds into the observer DTB.
Invalid or overlapping ranges stop the shim before kernel entry. The observer
uses its own command line and has no rootfs mounting path.

Build from the reviewed kit and exact V46 reference:

```sh
bash scripts/79_pack_m_r8_ramboot.sh .work/m-r8-observer/kit \
  .work/m-r8-observer/linux-7.3.7 /path/to/v46-reference.img \
  .work/m-r8-ramboot
```

The local candidate is `.work/m-r8-ramboot-v4/boot-m-r8-ram-observer.img`,
46,043,136 bytes, SHA-256:

```text
096ec2ecfd147003655bb1e5375ec669999674425fe042d9aaba928a3f34e9e5
```

The Android container was independently unpacked and its kernel, ramdisk
and header DTB matched the packer's inputs. The same shim, built with a
QEMU `virt` DTB, reached `/init` with the observer ramdisk; the missing-initrd
control did not enter Linux. This verifies the handoff code in emulation,
not the lmi bootloader's placement or board-specific runtime behavior.

The device was reachable over USB SSH on the downstream 4.19 system;
Fastboot did not enumerate. Battery was 5% and reported `Charging`. No
experiment was claimed and no reboot or image transfer was attempted.
Once the handset is adequately charged and in bootloader Fastboot, use
the v4 gate for an exact-hash, one-shot trial with a confirmed recovery path.

On 9 December, the phone enumerated in Windows bootloader Fastboot
(`product=lmi`, `unlocked=yes`, `is-userspace=no`). The download limit was
805,306,368 bytes, but battery voltage was 3,775 mV, below the repository's
existing D110 hardware-trial floor of 3,800 mV. Fastboot did not report an
actual battery percentage. The trial stayed unclaimed and no image was sent.

### First hardware result — 9 December

A later preflight measured 4,250 mV. One v4-authorized temporary boot
sent the exact image above successfully. The handset enumerated
`1d6b:0104` as `LMI-OBSERVER`. Windows shared the composite device with
WSL via USB/IP; a host-only libusb/TAP bridge worked around the absence
of WSL's `rndis_host` driver. TCP port 9000 returned the live observer
journal. It reported kernel `7.3.7-m-r8`, USB controller `a600000.usb`,
`usb0` at `172.16.42.1/24`, and `observer ready; staying alive`.

[Redacted handset evidence](../../logs/m-r8-first-ram-observer-20261209.redacted.txt).
This qualifies one RAM boot through `/init` and the USB journal on lmi.
It does not qualify a persistent write, postmarketOS userdata, standby
drain or other peripherals.

## Order after the first boot milestone

1. Establish a postmarketOS userspace and a matched kernel/DTB/rootfs
   baseline. Keep the existing downstream system as a separate comparison.
2. Verify storage and wake recovery before a suspend campaign. Compare UFS
   clock handling as one controlled change; record suspend residency, IRQs,
   battery temperature and raw gauge boundaries in comparable charge windows.
   Keep electrical current measurements separate from gauge estimates.
3. Qualify display and touch with their matching DT wiring, then verify
   playback and microphone separately. Camera quality and pop-up mechanics
   need their own validation and are not prerequisites for server use.
