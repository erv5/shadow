#!/usr/bin/env bash
# publish-repo.sh — regenerate the apt index for the soardev repo and stage it
# into a checkout of erv5/repo. Run after lane debs have been downloaded into
# ./release-debs/. Idempotent: only rewrites Packages*/Release when content
# actually changed.
#
# Usage: publish-repo.sh <repo-checkout-dir> <debs-dir>
set -euo pipefail

REPO_DIR="${1:?usage: publish-repo.sh <repo-checkout-dir> <debs-dir>}"
DEBS_DIR="${2:?usage: publish-repo.sh <repo-checkout-dir> <debs-dir>}"

command -v dpkg-scanpackages >/dev/null 2>&1 || { echo "error: dpkg-scanpackages not found" >&2; exit 1; }

mkdir -p "$REPO_DIR/debs"

# Copy any debs in, newest-wins per package id (dpkg-scanpackages takes the
# first occurrence; keep only the latest version of each package id).
cp -f "$DEBS_DIR"/*.deb "$REPO_DIR/debs/" 2>/dev/null || true

# Prune to latest version per (package id, architecture). The same package at
# the same version ships as separate debs per lane (rootless=iphoneos-arm64,
# roothide=iphoneos-arm64e); those are distinct and must coexist, so the key
# includes Architecture, not just Package.
python3 - "$REPO_DIR/debs" <<'PY'
import os, re, subprocess, sys
debs = sys.argv[1]
def ver_key(v):
    return [int(t) if t.isdigit() else t for t in re.split(r'([0-9]+)', v)]
latest = {}
for f in os.listdir(debs):
    if not f.endswith('.deb'): continue
    p = os.path.join(debs, f)
    try:
        raw = subprocess.check_output(
            ['dpkg-deb','-f',p,'Package','Version','Architecture']).decode().splitlines()
    except Exception:
        continue
    # dpkg-deb -f prints bare values on some builds, "Field: value" on others;
    # strip any "Field: " label so the key is just (pkgid, arch) either way.
    vals = [l.split(': ',1)[1] if ': ' in l else l for l in raw]
    if len(vals) < 3: continue
    pkgid, ver, arch = vals[0].strip(), vals[1].strip(), vals[2].strip()
    # Drop obsolete pre-rename Shadow builds -- our old me.jjolano.shadow and
    # anyone else's (Misty's, jjolano's). This repo serves only the erv5 fork;
    # dependency debs (com.opa334.*, me.jjolano.fmwk.hookkit) are unaffected.
    if pkgid.startswith('me.jjolano.shadow') and not pkgid.startswith('me.jjolano.shadow.erv5'):
        continue
    key = (pkgid, arch)
    cur = latest.get(key)
    if cur is None or ver_key(ver) > ver_key(cur[0]):
        latest[key] = (ver, p)
keep = {v[1] for v in latest.values()}
for f in os.listdir(debs):
    p = os.path.join(debs, f)
    if f.endswith('.deb') and p not in keep:
        os.remove(p)
PY

# Regenerate the package index. Paths in Packages must be relative to the repo
# root, so scan from inside the repo dir.
( cd "$REPO_DIR" && dpkg-scanpackages -m debs /dev/null > Packages )

gzip -9 -c "$REPO_DIR/Packages" > "$REPO_DIR/Packages.gz"
if command -v bzip2 >/dev/null 2>&1; then
  bzip2 -9 -c "$REPO_DIR/Packages" > "$REPO_DIR/Packages.bz2"
fi

# Release file: fixed metadata + fresh SHA256/SHA512 checksums for the index
# files. MD5/SHA1 are deprecated for apt integrity and intentionally omitted.
DATE="$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
cat > "$REPO_DIR/Release" <<EOF
Origin: soardev repo
Label: soardev repo
Suite: stable
Version: 1.0
Codename: soardev
Date: $DATE
Architectures: iphoneos-arm64 iphoneos-arm64e
Components: main
Description: soardev repo: Shadow fork (beta) by erv5, based on jjolano/shadow
EOF
( cd "$REPO_DIR" && for algo in 256 512; do
  echo "SHA${algo}:" >> Release
  for f in Packages Packages.gz Packages.bz2; do
    [ -f "$f" ] || continue
    printf ' %s %16d %s\n' "$(shasum -a "$algo" "$f" | awk '{print $1}')" "$(stat -f%z "$f" 2>/dev/null || stat -c%s "$f")" "$f" >> Release
  done
done )

# Sign the index when a signing key is available. CI passes the repo key as
# REPO_GPG_PRIVATE_KEY (ascii-armored private key); it is imported into a
# throwaway GNUPGHOME so nothing persists on the runner. Produces InRelease
# (inline clearsigned, what modern apt fetches first) + Release.gpg (detached,
# legacy), and publishes the matching PUBLIC key as soardev-repo.gpg so clients
# can verify. With no key the index is left unsigned, loudly, and any stale
# signatures are removed so a tampered index can't ride an old signature.
_shdw_gpg_cleanup() { [ -n "${_SHDW_TMP_GNUPGHOME:-}" ] && rm -rf "$_SHDW_TMP_GNUPGHOME"; }
trap _shdw_gpg_cleanup EXIT
SIGN_KEY=""
if [ -n "${REPO_GPG_PRIVATE_KEY:-}" ]; then
  _SHDW_TMP_GNUPGHOME="$(mktemp -d)"; chmod 700 "$_SHDW_TMP_GNUPGHOME"
  export GNUPGHOME="$_SHDW_TMP_GNUPGHOME"
  printf '%s\n' "$REPO_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
  SIGN_KEY="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')"
fi
if [ -n "$SIGN_KEY" ]; then
  ( cd "$REPO_DIR"
    rm -f Release.gpg InRelease
    gpg --batch --yes --pinentry-mode loopback --local-user "$SIGN_KEY" --armor --detach-sign -o Release.gpg Release
    gpg --batch --yes --pinentry-mode loopback --local-user "$SIGN_KEY" --clearsign -o InRelease Release
    gpg --batch --yes --armor --export "$SIGN_KEY" > soardev-repo.gpg )
  echo "signed index (InRelease + Release.gpg) with key $SIGN_KEY; published public key soardev-repo.gpg"
else
  ( cd "$REPO_DIR" && rm -f Release.gpg InRelease )
  echo "WARNING: REPO_GPG_PRIVATE_KEY not set -- repo index is UNSIGNED" >&2
fi

echo "published index for $(ls "$REPO_DIR/debs"/*.deb 2>/dev/null | wc -l | tr -d ' ') deb(s) in $REPO_DIR"
