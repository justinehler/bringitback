#!/usr/bin/env bash
# Bump every package-manager recipe under packaging/ to a published release.
#
#   packaging/update-manifests.sh <version> [checksums.txt]
#
# <version> is the release version without the leading "v" (e.g. 0.0.9). Hashes come
# from the release's checksums.txt, downloaded from GitHub unless a local copy is given.
# Rewrites in place (review with `git diff packaging/`):
#   homebrew/Casks/bringitback.rb, homebrew/Formula/bib.rb, scoop/bringitback.json,
#   winget/JustinEhler.BringItBack.yaml, aur/PKGBUILD (pkgrel reset to 1)
set -euo pipefail

repo="justinehler/bringitback"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $# -lt 1 || $# -gt 2 || "$1" == -h || "$1" == --help ]]; then
  sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 2
fi
version="${1#v}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
  echo "error: '$1' is not a release version like 0.0.9" >&2
  exit 2
fi

tmp=""
trap '[[ -n "$tmp" ]] && rm -f "$tmp"' EXIT
if [[ $# -eq 2 ]]; then
  sums="$2"
else
  tmp="$(mktemp)"
  sums="$tmp"
  url="https://github.com/$repo/releases/download/v$version/checksums.txt"
  echo "Fetching $url"
  curl -fsSL "$url" -o "$sums"
fi
[[ -s "$sums" ]] || { echo "error: checksums file '$sums' is empty or missing" >&2; exit 1; }

python3 -I - "$here" "$version" "$sums" <<'PY'
import json, pathlib, re, sys

here, version, sums_path = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]

sums = {}
for line in pathlib.Path(sums_path).read_text().splitlines():
    parts = line.split()
    if len(parts) == 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
        sums[parts[1].lstrip("*")] = parts[0].lower()

def sha(asset):
    if asset not in sums:
        sys.exit(f"error: {asset} is not listed in checksums.txt")
    return sums[asset]

VERSION = r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?"

# Replace the old version wherever it stands alone or after a "v" (tags in URLs), but not
# inside a longer dotted number such as a 1.6.0 schema version.
def bump_versions(text, old):
    return re.sub(r"(?<![\d.])" + re.escape(old) + r"(?![\w.])", version, text)

# Nothing is written until every file has been rewritten successfully.
pending = []

def write(path, text):
    pending.append((path, text))

# Ruby (cask + formula): bump the version, then give the n-th `sha256` the hash of the
# asset named by the n-th download `url` (casks put sha256 first, formula blocks after).
def ruby(path):
    text = path.read_text()
    old = re.search(r'^\s*version "(' + VERSION + r')"', text, re.M).group(1)
    text = bump_versions(text, old)
    assets = [u.replace("#{version}", version).rsplit("/", 1)[1]
              for u in re.findall(r'^\s*url "(https://[^"]+)"', text, re.M)]
    hashes = iter(assets)
    def entry(m):
        asset = next(hashes, None)
        if asset is None:
            sys.exit(f"error: {path}: more sha256 lines than download urls")
        return f'{m.group(1)}"{sha(asset)}"'
    text, n = re.subn(r'^(\s*sha256 )"[0-9a-f]{64}"', entry, text, flags=re.M)
    if n != len(assets):
        sys.exit(f"error: {path}: {n} sha256 lines for {len(assets)} download urls")
    write(path, text)

def scoop(path):
    data = json.loads(path.read_text())
    arch = data["architecture"]["64bit"]
    arch["url"] = [bump_versions(u, data["version"]) for u in arch["url"]]
    arch["hash"] = [sha(u.rsplit("/", 1)[1]) for u in arch["url"]]
    data["version"] = version
    write(path, json.dumps(data, indent=4, ensure_ascii=False) + "\n")

def winget(path):
    text = path.read_text()
    old = re.search(r"^PackageVersion: (" + VERSION + r")$", text, re.M).group(1)
    text = bump_versions(text, old)
    out, asset = [], None
    for line in text.splitlines(keepends=True):
        m = re.match(r"\s*InstallerUrl: (\S+)", line)
        if m:
            asset = m.group(1).rsplit("/", 1)[1]
        if re.match(r"\s*InstallerSha256: [0-9A-Fa-f]{64}", line):
            line = re.sub(r"[0-9A-Fa-f]{64}", sha(asset).upper(), line)
        out.append(line)
    write(path, "".join(out))

# PKGBUILD: each sha256sums entry carries a trailing `# <asset>` comment naming its source.
def pkgbuild(path):
    text = path.read_text()
    text = re.sub(r"^pkgver=.*$", f"pkgver={version}", text, flags=re.M)
    text = re.sub(r"^pkgrel=.*$", "pkgrel=1", text, flags=re.M)
    def entry(m):
        prefix, middle, source = m.groups()
        asset = source.replace("${pkgver}", version)
        return f"{prefix}'{sha(asset)}'{middle}# {source}"
    text, n = re.subn(r"^(.*?)'[0-9a-f]{64}'(.*?)# (\S+)$", entry, text, flags=re.M)
    if n == 0:
        sys.exit(f"error: {path}: no sha256sums entries with # <asset> comments")
    write(path, text)

ruby(here / "homebrew/Casks/bringitback.rb")
ruby(here / "homebrew/Formula/bib.rb")
scoop(here / "scoop/bringitback.json")
winget(here / "winget/JustinEhler.BringItBack.yaml")
pkgbuild(here / "aur/PKGBUILD")

for path, text in pending:
    if text != path.read_text():
        path.write_text(text)
        print(f"updated  {path.relative_to(here)}")
    else:
        print(f"current  {path.relative_to(here)}")
PY

echo "Done. Review with: git diff -- packaging/"
echo "AUR: run 'makepkg --printsrcinfo > .SRCINFO' in the AUR checkout after copying PKGBUILD."
