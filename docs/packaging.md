## Packages (OpenWrt 25.12+, apk)

OpenWrt 25.12 and later use apk-tools 3 and `.apk` packages. There are three ways to
get a package: Install it from the signed feed, build it from the prebuilt binaries
(quick, no SDK), or build it in the OpenWrt SDK.

### Install from the feed

```sh
wget -O /etc/apk/keys/unifi-openwrt.pem https://antoniocosta.github.io/unifi-openwrt/keys/unifi-openwrt.pem
echo "https://antoniocosta.github.io/unifi-openwrt/$(cat /etc/apk/arch)/packages.adb" > /etc/apk/repositories.d/unifi-openwrt.list
apk update
apk add unifi-openwrt
```

Upgrade with `apk update`, then `apk upgrade unifi-openwrt`. When a feed cannot be
reached, `apk update` prints a warning and ends with an error code, and the other
feeds still work.

The package brings neither the key nor the feed line: An AP follows the feed only when
its user added both. That way a feed that cannot be reached never breaks `apk update`
for somebody who did not ask for it.

A package that was installed from a file finds later versions in the feed once the key
and the line are there. apk pins a package installed from a file to that file:
`apk upgrade` then says OK and changes nothing. Run `apk add --upgrade unifi-openwrt`
once to upgrade it and remove the pin.

A system upgrade removes every added package. Run `apk update` and
`apk add unifi-openwrt` after it. Packages built from this tree put the key and the
line on sysupgrade's keep list. Release 0.6.1 does not: After a system upgrade from
it, add the key and the line again first.

### Build from the prebuilt binaries

```sh
tools/build.sh            # cross-compile dist/openwrt/bin/uow-{armv7,aarch64,mipsel,mips,x86_64}
tools/mkapk.sh --get-apk  # once: fetch a static apk-tools 3 (Alpine) to ~/.local/opt/apk-tools/bin
tools/mkapk.sh            # packages for common arches, into dist/apk/
tools/mkapk.sh arm_cortex-a15_neon-vfpv4   # or only the arch(es) you need
```

`tools/mkapk.sh` needs an apk-tools 3 that has `mkpkg` (the `apk` on OpenWrt devices
does not). It looks at `$APK`, then `~/.local/opt/apk-tools/bin/apk`, then `apk` in
`PATH`. `--get-apk` (x86_64 hosts) downloads Alpine's `apk-tools-static` and checks
it against the Alpine package index before installing it.

apk installs a package only if its arch is listed in the device's `/etc/apk/arch`, so
there is one package per OpenWrt arch. Find yours with `cat /etc/apk/arch` on the
device. The packages are small (about 4 MB). A single package holding every binary
would take about 50 MB unpacked, too big for most flash. Arches without a matching binary
(ARMv5/v6, ARM cores without an FPU, mips64, i386) are skipped. Use the SDK route for
those.

Output: `dist/apk/unifi-openwrt_<version>_<arch>.apk`. The version comes from
`packaging/openwrt/unifi-openwrt/Makefile` (set `VERSION=` to override).

### Install a package file

Copy the package for your arch to the device, then:

```sh
apk update
apk add --allow-untrusted ./unifi-openwrt_*.apk
```

`--allow-untrusted` is needed because the package is not signed with a key in
`/etc/apk/keys`. apk installs the dependencies (`hostapd-utils`, `kmod-nft-bridge`, `kmod-veth`,
`iw`, `nftables`) from the OpenWrt repositories, so run `apk update` first.

After installing, the service is installed but does nothing: `option enabled '0'` in
`/etc/config/unifi-openwrt` is the default. To see which UniFi models suit the AP, run:

```sh
uow -ap local -mac "$(cat /sys/class/net/br-lan/address)" -suggest
```

Then turn it on:

```sh
uci set unifi-openwrt.main.model='<code from the list>'
uci set unifi-openwrt.main.inform_url='http://192.168.1.1:8080/inform'   # your controller
uci set unifi-openwrt.main.enabled='1'; uci commit unifi-openwrt
/etc/init.d/unifi-openwrt start
```

and click Adopt in the UniFi controller. Logs: `logread -e uow`. If something is
missing, `uow -doctor` checks the setup ([README](../README.md#check-your-setup)).

A full hostapd is recommended (802.11k/v, runtime deny list), but the
package does not require one. Every wpad/hostapd variant, basic or full, provides the
same virtual names, so a dependency could only name one concrete variant. That would
choose the TLS library for you and would conflict with the `wpad-basic-*` that images
ship. If a basic variant is installed, the install script says so. To swap it, use
a cable, as the Wi-Fi restarts. The command puts the basic package back when the
full one cannot be installed. Removing a package stops the `wpad` service, so it is
enabled and started again. With less than 3072 kB of free flash space the swap does not
start, because the way back could fail too:

```sh
if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { exit (f+0 < 3072) }'; then apk update && { apk del wpad-basic-mbedtls && apk add wpad-mbedtls || { apk del wpad-mbedtls; apk add wpad-basic-mbedtls; }; } && /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The swap needs 3072 kB of free flash space'; false; fi
```

Optional extras: `usteer` (band steering), `alsa-utils` (Locate beep), `snmpd`.

The package keeps `/etc/config/unifi-openwrt` as a conffile. It adds
`/etc/unifi-openwrt/` (adoption state, including the device key) to sysupgrade's keep
list, so an upgraded AP stays adopted.

### Upgrade from a file, and remove

```sh
apk add --allow-untrusted ./unifi-openwrt_<newer>.apk   # upgrade; a running daemon restarts
apk del unifi-openwrt                                    # stops and disables the service
rm -rf /etc/unifi-openwrt                                # optional: forget the adoption state
```

Removing the package leaves the Wi-Fi settings the controller applied in
`/etc/config/wireless` as they are. Forget the device in the UniFi controller too.

If unifi-openwrt was installed earlier with `dist/openwrt/install.sh`, the package
takes over `/usr/bin/uow`, `/etc/init.d/unifi-openwrt` and
`/etc/init.d/unifi-openwrt-early`. apk protects files under
`/etc`, so an existing `/etc/config/unifi-openwrt` that differs from the packaged one is
kept, and the package's version is saved next to it as `.apk-new`.

### Build the feed

```sh
tools/build.sh && tools/mkapk.sh
FEED_SIGNING_KEY=<private key> tools/mkfeed.sh <outdir> dist/apk [<older apk dir>...]
tools/mkfeed_test.sh      # tests mkfeed.sh with made-up packages and a throwaway key
```

`tools/mkfeed.sh` writes a folder of static files: Per arch the packages and a signed
index `packages.adb`, the public key in `keys/`, and an `index.html`. Every apk dir given
stays in the feed, so older versions can be kept. The output folder must be new or empty.

Only the index is signed. It carries the hash of every package, so apk refuses a package
that was changed after signing, and an index signed with another key. The signing key is
a private key kept off the repository. The public key is
`packaging/files/etc/apk/keys/unifi-openwrt.pem`, and `mkfeed.sh` stops when the two do
not belong together.

`UOW_FEED_URL` in the package Makefile is the feed's address. Set `FEED_URL=` for
`mkfeed.sh` to try a feed elsewhere.

### OpenWrt SDK

`packaging/openwrt/unifi-openwrt/Makefile` is a standard OpenWrt package Makefile
(`golang-package.mk` from the packages feed; needs golang 1.26, which the
openwrt-25.12 packages feed has). It builds `cmd/uow` for the SDK's target, with the
right `GOARM`/`GOMIPS` for every arch, and makes a signed package when the SDK or
buildroot has signing keys. In the SDK:

```sh
echo "src-link unifi_openwrt $PWD/../unifi-openwrt/packaging/openwrt" >> feeds.conf.default
./scripts/feeds update packages unifi_openwrt
./scripts/feeds install unifi-openwrt
make defconfig
make package/unifi-openwrt/compile V=s
# result: bin/packages/<arch>/unifi_openwrt/unifi-openwrt-<version>.apk
```

By default the Makefile builds the source tree it sits in. Set `UOW_SRC_DIR=` to build
another checkout. For a published feed, switch to the commented `PKG_SOURCE_*` lines.
Its dependencies are `hostapd-utils`, `kmod-nft-bridge` and `kmod-veth`. `iw` and `nftables` come
with default images and are left out, because Kconfig cannot express "iw or iw-full".

## Tested

On one device only (OpenWrt 25.12, `arm_cortex-a15_neon-vfpv4`, apk-tools 3.0.5):
Installing over an install.sh setup (apk takes over `/usr/bin/uow` and the init script,
the existing `/etc/config/unifi-openwrt` is kept and the package default lands in
`unifi-openwrt.apk-new`, the running daemon restarts), `apk del` (service stopped and
disabled, config and `/etc/unifi-openwrt` kept) and reinstalling (service enabled and
started again, adoption kept). The other architectures are built the same way. Installs
on some of them are in the README's [Tested devices](../README.md#tested-devices).
The SDK Makefile has not been built yet.

The feed was tested in a virtual machine only (OpenWrt 25.12.7 x86/64, apk-tools 3.0.5),
with a test key and a local web server: Install, upgrade and a system upgrade, and the
refusal of a missing key, a wrong key and a changed package.
