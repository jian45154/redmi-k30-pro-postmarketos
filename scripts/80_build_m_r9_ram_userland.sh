#!/usr/bin/env bash
# Build the M-r9 RAM root from verified repository indexes and a frozen APK cache.
set -euo pipefail
export LC_ALL=C
[[ $# == 5 ]] || { echo "Usage: $0 M_R8_KIT APK_STATIC APK_CACHE APK_KEYS NEW_DIR" >&2; exit 2; }
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/lib/m-r9-userland" && pwd)
base=$(realpath -e "$1")
apk=$(realpath -e "$2")
cache=$(realpath -e "$3")
keys=$(realpath -e "$4")
mkdir -- "$5"
work=$(realpath -e "$5")
(cd "$base" && sha256sum -c SHA256SUMS)
grep -Fxq 'Kernel: 7.3.7-m-r8' "$base/BUILD.txt"
mkdir "$work/cache" "$work/root" "$work/kit" "$work/keys"
while read -r sum name; do
	cp -- "$cache/$name" "$work/cache/$name"
done < "$src/packages.SHA256SUMS"
(cd "$work/cache" && sha256sum -c "$src/packages.SHA256SUMS")
install -m 0644 "$keys"/alpine-devel@*.rsa.pub \
	"$keys/build.postmarketos.org.rsa.pub" "$work/keys/"
printf '%s\n' https://mirror.nura.eco/postmarketos/v26.06 \
	https://dl-cdn.alpinelinux.org/alpine/v3.24/main > "$work/repositories"

root="$work/root"
sudo -n "$apk" --root "$root" --arch aarch64 --keys-dir "$work/keys" \
	--repositories-file "$work/repositories" --cache-dir "$work/cache" \
	--no-network --initdb --no-scripts add busybox openrc postmarketos-release postmarketos-baselayout
sudo -n chown -R "$(id -u):$(id -g)" "$root"
if [[ -f "$root/var/log/apk.log" ]]; then
	mv "$root/var/log/apk.log" "$work/apk-install.log"
fi

awk -F: '/^P:/{name=$2} /^V:/{print name, $2}' "$root/lib/apk/db/installed" |
	sort > "$work/packages.txt"
test "$(wc -l < "$work/packages.txt")" -eq 14
grep -Fxq 'ID="postmarketos"' "$root/etc/os-release"
grep -Fxq 'VERSION_ID="v26.06"' "$root/etc/os-release"
test -z "$(find "$root/etc/runlevels" -mindepth 2 -print -quit)"

# The package hooks are disabled. Supply BusyBox applet links ourselves.
qemu-aarch64 -L "$root" "$root/bin/busybox" --list > "$work/busybox-applets"
while IFS= read -r applet; do
	if [[ ! -e "$root/bin/$applet" && ! -L "$root/bin/$applet" ]]; then
		ln -s busybox "$root/bin/$applet"
	fi
done < "$work/busybox-applets"
mkdir -p "$root"/{proc,sys,dev,run,usr/libexec}
install -m 0755 "$src/init" "$root/init"
install -m 0644 "$src/inittab" "$root/etc/inittab"
install -m 0755 "$src/lmi-ram-proof" "$root/etc/init.d/lmi-ram-proof"
ln -s ../../init.d/lmi-ram-proof "$root/etc/runlevels/default/lmi-ram-proof"

# Reuse the verified M-r8 monitoring code, with mounts owned by M-r9 PID 1.
gzip -dc "$base/initramfs-linux7.cpio.gz" | cpio --quiet -i --to-stdout init > "$work/m-r8-init"
sed -e '/^mount -t \(proc\|sysfs\|devtmpfs\|tmpfs\)[[:space:]]/d' \
	-e 's@^RUNDIR=/run$@RUNDIR=/run/lmi-observer@' \
	-e '/^log "kernel:/a\if [ -r /run/lmi-ram-proof ]; then log "$(cat /run/lmi-ram-proof)"; else log "M-r9 OpenRC proof missing"; fi' \
	"$work/m-r8-init" > "$root/usr/libexec/lmi-observer"
chmod 0755 "$root/usr/libexec/lmi-observer"
for entry in init usr/libexec/lmi-observer etc/init.d/lmi-ram-proof; do
	qemu-aarch64 -L "$root" "$root/bin/busybox" sh -n "$root/$entry"
done
find "$root" -type f -perm /6000 -exec chmod a-s {} +
find "$root" -exec touch -h -d @0 {} +
(
	cd "$root"
	find . -print0 | sort -z | cpio --quiet --null -o -H newc --reproducible --owner=0:0 | gzip -n -9
) > "$work/kit/initramfs-linux7.cpio.gz"
cp "$base"/{Image,kernel.config,linux7-cmdline.bin,sm8250-xiaomi-lmi-observer.dtb} "$work/kit/"
cp "$work/packages.txt" "$src/packages.SHA256SUMS" "$work/kit/"
(
	cd "$work/kit"
	printf 'Version: M-r9\nKernel: 7.3.7-m-r8\nUserspace: postmarketOS v26.06 (RAM), OpenRC\n' > BUILD.txt
	sha256sum BUILD.txt Image kernel.config linux7-cmdline.bin sm8250-xiaomi-lmi-observer.dtb \
		initramfs-linux7.cpio.gz packages.txt packages.SHA256SUMS > SHA256SUMS
	sha256sum -c SHA256SUMS
)
