# Installation

> **Beta.** The current image is FR_OS 2.0.0-beta.1, a pre-release for
> testing. Details may still change before 2.0.0.

FR_OS ships as one hybrid ISO image for amd64. The same file boots from a
USB stick or a disk, on BIOS and on UEFI machines, and in virtual
machines. It is a Debian 12 (bookworm) live system with FR_OS's Go and Rust
binaries and systemd units already inside; nothing is downloaded during
installation.

## 1. Download and verify

From the release's page (the current one is
[v2.0.0-beta.1](https://github.com/starsmash29/FR_OS-Community/releases/tag/v2.0.0-beta.1)),
download three files:

| File | What |
|---|---|
| `FR_OS-2.0.0-beta.1-amd64.iso` | The installer image |
| `SHA256SUMS` | The SHA-256 checksum of every file in the release |
| `SHA256SUMS.sig` | The Ed25519 signature over `SHA256SUMS` |

There is no separate checksum file per image: `SHA256SUMS` covers the
ISO and the release tarball (`fr_os-2.0.0-beta.1-amd64.tar.gz`, which only
the updater needs). Always check the image before you write it: a
firewall from a tampered image protects nobody.

**Check the signature**, with FR_OS's public release key
[`release/keys/fros-release-2.pem`](../../../release/keys/fros-release-2.pem)
from this repository (OpenSSL 3.0 or later):

```console
$ curl -fLO https://raw.githubusercontent.com/starsmash29/FR_OS-Community/main/release/keys/fros-release-2.pem
$ openssl pkeyutl -verify -pubin -inkey fros-release-2.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
Signature Verified Successfully
```

The key's fingerprint (SHA-256 of its DER encoding) is
`c6e5e3431ea104de0aef8e7d7350e71f1199eba85ded658662d1678eef6508d2`;
`openssl pkey -pubin -in fros-release-2.pem -outform DER | sha256sum`
prints it.

**Then check the image** against the signed list. `--ignore-missing`
skips the tarball if you didn't download it:

```console
$ sha256sum --check --ignore-missing SHA256SUMS
FR_OS-2.0.0-beta.1-amd64.iso: OK
```

Don't write the image if either check fails.

On Windows, PowerShell prints the image's checksum with
`Get-FileHash .\FR_OS-2.0.0-beta.1-amd64.iso -Algorithm SHA256`; compare it
with the ISO's line in `SHA256SUMS` (the case of the letters doesn't
matter). The signature check runs with the `openssl.exe` that ships with
Git for Windows (`C:\Program Files\Git\usr\bin\openssl.exe`), with the
same arguments as above.

## 2. Write the image

**USB stick or disk** (everything on the target is erased):

```console
$ lsblk                          # find the stick, for example /dev/sdX
$ sudo dd if=FR_OS-2.0.0-beta.1-amd64.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

On Windows or macOS, a raw image writer such as balenaEtcher or Rufus (in
"DD image" mode) does the same.

Use a stick or disk bigger than the image: the free space after it
becomes the persistence partition (see below). 8 GB or more is a good
size.

**Virtual machine:** a VM boots best from a virtual disk, so that
persistence works: write the ISO onto a virtual disk of 8 GB or more (for
example `qemu-img convert -f raw -O qcow2 FR_OS-2.0.0-beta.1-amd64.iso fr_os.qcow2`
followed by `qemu-img resize fr_os.qcow2 8G`) and boot from it. Booting the
ISO as a CD works too, but a CD is read-only, so nothing is kept across
reboots unless you add a second disk for persistence (see below).

## 3. Connect the cables

Before the first boot, connect:

- one port to the **upstream** network (your ISP modem or the office
  network): this will become the WAN;
- one port to the **network you want to protect**: a switch, an access
  point or a single test computer. This will become the LAN.

First boot tells the two apart on its own (see
[First boot](first-boot.md#2-how-the-wan-is-found)), so you don't need to
know which port is which. For the first test, connect a single computer to
the LAN rather than your whole network.

## 4. Boot

Select the stick or disk in the firmware's boot menu. The boot menu offers:

| Entry | Use |
| --- | --- |
| **FR_OS** | The normal boot. |
| **FR_OS (fail-safe mode)** | For hardware that hangs on boot: turns off ACPI, SMP, mode setting and other features. Use it only to diagnose. |

The beta image is not signed for Secure Boot. If the firmware refuses to
start it, turn Secure Boot off in the firmware settings.

The router boots with a fail-closed firewall (nothing in, nothing
forwarded) until it has a configuration, then runs its first-boot setup.

## Persistence

The image is a live system: everything written after boot is kept in
memory. To keep your configuration across reboots, FR_OS uses Debian's
live-boot persistence: a partition labelled `persistence` on which the
whole root filesystem is overlaid.

**It is automatic.** On the first boot from a USB stick or disk, before
the first-boot setup runs, FR_OS looks at the boot medium. If there is at
least 256 MiB of free space after its last partition, it adds a new
partition there, formats it, and reboots once. Existing partitions are
never touched. After that reboot, the first-boot setup runs on the
persistent system, so the password and settings it makes survive.

You can check the state at any time:

```console
# firewall-cli persistence status
```

**When it is skipped.** Automatic persistence is skipped (and the reason
logged on the console) when the medium is read-only (a CD), has too little
free space, or its partition table is full. You can then put the
persistence partition on a second, empty disk:

```console
# firewall-cli persistence create /dev/sdb
```

On a disk that already has partitions, `persistence create` refuses unless
you pass `--wipe` (it then asks for confirmation, or takes `--yes`).

## Next

The router is now running its [first boot](first-boot.md).
