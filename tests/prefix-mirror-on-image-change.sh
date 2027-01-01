#!/bin/bash
# Copyright (C) 2026 Lubos Dolezel
#
# The directories of the system image are mirrored into a prefix when it is created and again when the image
# has changed since the last mirroring. A directory that only exists in the read-only lower layer refuses the
# user (also under the guest's sudo); a mirrored one does not.
#
# usage: prefix-mirror-on-image-change.sh <new prefix path> [<image path, default /usr/local/libexec/darling>]
# Needs an installed Darling in the PATH (setuid install, overlayfs) and `sudo -n touch` for the image step.
# Cases: a new prefix; a prefix from before the directory existed (directory and stamp removed); a second start
# of an unchanged image does not mirror (a directory removed behind its back stays missing); a changed image
# (a directory's modification time bumped) mirrors again; an opaque directory shows the image's files again;
# the prefix keeps working after a restart.
P=$1
IMG=${2:-/usr/local/libexec/darling}
D=System/Library/LaunchDaemons
[ -n "$P" ] || { echo "usage: $0 <new prefix path> [image]"; exit 2; }
export DPREFIX=$P
fails=0
ok() { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }
start_and_touch() { # name; as user and as sudo, in a dir
    darling shell /usr/bin/touch "/$D/$1-user" 2>/dev/null </dev/null && darling shell /usr/bin/sudo /usr/bin/touch "/$D/$1-sudo" 2>/dev/null </dev/null
}

# 1. a new prefix mirrors at creation
if start_and_touch new; then ok "a new prefix lets the user and sudo create files in $D"; else bad "new prefix"; fi
[ -s "$P/.darling-image-mirror" ] && ok "the stamp is written" || bad "no stamp"
darling shutdown >/dev/null 2>&1

# 2. a prefix from before the directory existed: no directory, no stamp
rm -f "$P/$D"/* ; rmdir "$P/$D" && rm -f "$P/.darling-image-mirror"
if start_and_touch old; then ok "an old prefix mirrors the missing directory at its first start"; else bad "old prefix"; fi
[ -s "$P/.darling-image-mirror" ] && ok "the stamp is recorded after the update" || bad "no stamp after update"
darling shutdown >/dev/null 2>&1

# 3. the second start does not walk: a directory removed behind its back stays missing
rm -f "$P/$D"/* ; rmdir "$P/$D"
darling shell /usr/bin/true </dev/null >/dev/null 2>&1
if [ ! -d "$P/$D" ]; then ok "an unchanged image is not mirrored again"; else bad "mirrored although the image is unchanged"; fi
darling shutdown >/dev/null 2>&1

# 4. a changed image mirrors again
sudo -n touch "$IMG/System/Library" || { echo "SKIP: cannot touch the image"; exit 77; }
if start_and_touch changed; then ok "a changed image is mirrored at the next start"; else bad "changed image"; fi
darling shutdown >/dev/null 2>&1

# 5. a directory made through the mount before the image had it: overlayfs marks it opaque, which would
# hide the image's content there for good. The mark is set by hand here; a changed image removes it.
sudo -n setfattr -n trusted.overlay.opaque -v y "$P/$D" || { echo "SKIP: cannot mark the directory"; exit 77; }
rm -f "$P/.darling-image-mirror"
if darling shell /bin/sh -c "ls /$D/*.plist" </dev/null >/dev/null 2>&1; then ok "the image's files are seen again"; else bad "the image's files stay hidden"; fi
darling shutdown >/dev/null 2>&1

# 6. restart
if start_and_touch again; then ok "restart keeps working"; else bad "restart"; fi
darling shutdown >/dev/null 2>&1
[ $fails -eq 0 ] && echo "PASS: prefix-mirror-on-image-change"
exit $((fails != 0))
