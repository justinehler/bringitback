# Packaging and release signing

This folder holds the package-manager recipes for BringItBack, plus setup notes for the two optional signing systems in [`.github/workflows/release.yml`](../.github/workflows/release.yml): the Tauri in-app updater and Azure Artifact Signing for Windows. Without the signing secrets, a release builds exactly as v0.0.8 did: unsigned, with no updater files.

| File | Ships | Published to |
| --- | --- | --- |
| `homebrew/Casks/bringitback.rb` | Desktop app, macOS universal DMG | Homebrew tap |
| `homebrew/Formula/bib.rb` | `bib` CLI with man pages and completions (macOS universal, Linux x86_64) | Homebrew tap |
| `scoop/bringitback.json` | Desktop app (from the MSI) and `bib` CLI | Scoop bucket |
| `winget/JustinEhler.BringItBack.yaml` | Desktop app, NSIS installer | `microsoft/winget-pkgs` |
| `aur/PKGBUILD` | `bringitback-bin`: desktop app (from the .deb) and `bib` CLI | AUR |
| `update-manifests.sh` | Bumps all of the above to a release | — |

The recipes currently point at **v0.0.8** and carry that release's real SHA-256 hashes.

## After each release

Once the release is published and `checksums.txt` is up:

```bash
packaging/update-manifests.sh 0.0.9          # downloads the release's checksums.txt
packaging/update-manifests.sh 0.0.9 dist/checksums.txt   # or use a local copy
git diff -- packaging/
```

The script updates the version, URLs and hashes in every recipe and resets `pkgrel` to 1. If any asset is missing from `checksums.txt`, it exits without writing anything. Commit the result, then publish each recipe as described below.

## Tauri updater (signed in-app updates)

**What is wired:** the Rust side registers `tauri-plugin-updater` and `tauri-plugin-process` (only with the `desktop` feature, so headless `--no-default-features` builds are unaffected) and exposes `check_native_update` and `install_native_update` commands (restricted to the main window via `require_main`, never preview windows). The Settings modal automatically checks both GitHub Releases and the signed updater feed, offers a one-click **Download & install** button when a signed update is available, gracefully shuts down active jobs/mounts, and restarts into the new version. `plugins.updater` in `tauri.conf.json` points at:

```
https://github.com/justinehler/bringitback/releases/latest/download/latest.json
```

`bundle.createUpdaterArtifacts` is `false` in the committed config, so local and unsigned builds never require a key. CI turns it on automatically when both the private key (`TAURI_SIGNING_PRIVATE_KEY`) and a public key (`plugins.updater.pubkey` or `TAURI_UPDATER_PUBKEY`) are available.

### One-time setup

1. Generate a minisign key pair, ideally with a password:

   ```bash
   cd apps/desktop
   pnpm tauri signer generate -w ~/.tauri/bringitback-updater.key
   ```

   This writes `bringitback-updater.key` (private) and `bringitback-updater.key.pub` (public).

2. **Back up the private key and its password** in the password manager. If either is lost, installed copies can never accept another update, and every user would have to reinstall by hand.

3. Add these repository secrets (Settings → Secrets and variables → Actions):

   | Secret | Value |
   | --- | --- |
   | `TAURI_SIGNING_PRIVATE_KEY` | The full contents of `bringitback-updater.key` |
   | `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Its password (leave unset if the key has none) |

4. Provide the public key (the contents of `.pub`; it is not a secret) in one of two ways:
   - **Recommended:** commit it as `plugins.updater.pubkey` in `apps/desktop/src-tauri/tauri.conf.json`, so local release builds embed it too.
   - Or set it as the repository **variable** `TAURI_UPDATER_PUBKEY`. CI merges it into the config at build time.

   If the private key is set but no public key is found, CI prints a warning and builds without updater files instead of failing.

### What a signed release contains

| Platform | Updater asset (+ `.sig`) | Notes |
| --- | --- | --- |
| macOS | `BringItBack-<v>-macos-universal.app.tar.gz` | Used for both `darwin-aarch64` and `darwin-x86_64` |
| Windows | `BringItBack-<v>-windows-x64-setup.exe`, `…-windows-x64.msi` | The installers are signed directly. NSIS installs update with NSIS, and MSI installs update with MSI. |
| Linux | `BringItBack-<v>-linux-x64.AppImage` | The AppImage is built only when the updater is on. `.deb` and `.rpm` installs update through the package manager. |

The publish job writes `latest.json` for **tag** builds that have at least one signed bundle and uploads it with the release. `releases/latest/download/…` only resolves to the newest non-draft, non-prerelease release. That means prerelease tags (`v1.2.3-beta.1`) and drafts are never offered to users until you publish them as full releases.

The first release built with the key is the first one that can update itself. Users on v0.0.8 or earlier need to install it manually once.

**Hardening, later:** `plugins.updater.requireSignedVersion: true` makes the app reject a `latest.json` that pairs a newer version number with an older signed bundle. Turn it on only after confirming the CLI version in `pnpm-lock.yaml` writes the version into signatures (`tauri signer sign --app-version` exists). Otherwise every update is rejected.

## Azure Artifact Signing (Windows Authenticode via OIDC)

Azure Artifact Signing was previously called Trusted Signing. When all six repository **variables** below are set (plus a federated credential on the Entra ID app registration for `environment: release`), the Windows job authenticates via `Azure/login@v3` (GitHub OIDC — zero expiring client secrets), signs `bib.exe` before zipping it, signs the NSIS `.exe` and `.msi` installers after `tauri build` using `Azure/artifact-signing-action@v2` with SHA-256 digests and RFC 3161 timestamps from `http://timestamp.acs.microsoft.com`, and verifies each signature with `Get-AuthenticodeSignature`. If none of the variables are set, the Windows build stays unsigned.

### One-time setup (Azure portal)

1. Create an **Artifact Signing account** (Basic SKU is enough). Note its region endpoint, e.g. `https://eus.codesigning.azure.net/`.
2. Complete **identity validation** (Public Trust; individual developers are supported in the US and Canada), then create a **Public Trust certificate profile**.
3. Create (or reuse) an **app registration** in Microsoft Entra ID, and on the Artifact Signing account grant it the **Artifact Signing Certificate Profile Signer** role.
4. Under the app registration's **Certificates & secrets → Federated credentials**, add one GitHub Actions federated credential for the `release` environment:
   - **Organization:** `justinehler`
   - **Repository:** `bringitback`
   - **Entity type:** `Environment`
   - **GitHub environment name:** `release` (subject: `repo:justinehler/bringitback:environment:release`)
5. Add these six repository **variables** (Settings → Secrets and variables → Actions → Variables):

   | Variable | Value |
   | --- | --- |
   | `AZURE_CLIENT_ID` | Application (client) ID of the Entra ID app registration |
   | `AZURE_TENANT_ID` | Directory (tenant) ID |
   | `AZURE_SUBSCRIPTION_ID` | Azure subscription ID |
   | `AZURE_SIGNING_ENDPOINT` | Account endpoint, e.g. `https://eus.codesigning.azure.net/` |
   | `AZURE_SIGNING_ACCOUNT_NAME` | Artifact Signing account name |
   | `AZURE_SIGNING_CERT_PROFILE` | Certificate profile name |

### How it fits with the updater

Authenticode signing changes the installer bytes, which invalidates the minisign `.sig` files from `tauri build`. When the updater is also enabled, the workflow re-signs the final installers with `tauri signer sign` before collecting them, so `latest.json` always matches what users download.

### Known limit

The app executable **inside** the installers (`bringitback-desktop.exe`) is not signed. The Tauri bundler patches that binary for each installer type while bundling, which would break any signature added before `tauri build` finishes. Users see a signed installer, and SmartScreen checks the downloaded file. If the inner binary also needs a signature, switch the desktop build to Tauri's `bundle.windows.signCommand`, which the bundler calls after patching. Point it at a script that runs `Invoke-TrustedSigning` from the `TrustedSigning` PowerShell module.

## Publishing to each package manager

These recipes refer to the GitHub release assets by their exact names (`BringItBack-<v>-macos-universal.dmg`, `bib-cli-<v>-linux-x64.tar.gz`, `BringItBack_<v>_amd64.deb`, …). Keep `release.yml` and the recipes in sync if those names change.

### Homebrew (tap)

Create the tap repository `justinehler/homebrew-tap`, then copy `homebrew/Casks/bringitback.rb` → `Casks/` and `homebrew/Formula/bib.rb` → `Formula/` and push.

```bash
brew install --cask justinehler/tap/bringitback
brew install justinehler/tap/bib
brew audit --cask --strict justinehler/tap/bringitback   # before pushing changes
brew audit --strict justinehler/tap/bib
```

The DMG should be signed and notarized (the `APPLE_*` secrets) before the cask is announced. Homebrew is phasing out casks that fail Gatekeeper, and unsigned apps need a manual "Open Anyway". Once a release with the updater is out, uncomment `auto_updates true` in the cask.

### Scoop (bucket)

Create a bucket repository (e.g. `justinehler/scoop-bucket`) and copy `scoop/bringitback.json` into `bucket/`.

```powershell
scoop bucket add justinehler https://github.com/justinehler/scoop-bucket
scoop install justinehler/bringitback
```

Scoop unpacks the MSI into its app folder, so no installer runs, and it adds a Start-menu shortcut for the app and a `bib` shim for the CLI. `checkver`/`autoupdate` read new versions and hashes from the GitHub release and its `checksums.txt`, so the bucket's Excavator workflow can bump it without this script.

### WinGet

`winget/JustinEhler.BringItBack.yaml` is a singleton manifest for validating and testing locally:

```powershell
winget validate --manifest packaging\winget\JustinEhler.BringItBack.yaml
winget install --manifest packaging\winget\JustinEhler.BringItBack.yaml
```

`microsoft/winget-pkgs` wants the multi-file layout. Use `wingetcreate`, which generates it from the release and opens the PR:

```powershell
# First submission
wingetcreate new https://github.com/justinehler/bringitback/releases/download/v0.0.8/BringItBack-0.0.8-windows-x64-setup.exe
# Later releases
wingetcreate update JustinEhler.BringItBack --version 0.0.9 --urls https://github.com/justinehler/bringitback/releases/download/v0.0.9/BringItBack-0.0.9-windows-x64-setup.exe --submit
```

Copy the descriptions and tags from the template when `wingetcreate new` prompts for them.

### AUR (`bringitback-bin`)

```bash
git clone ssh://aur@aur.archlinux.org/bringitback-bin.git
cp packaging/aur/PKGBUILD bringitback-bin/
cd bringitback-bin
makepkg --printsrcinfo > .SRCINFO
makepkg -si            # test build and install
namcap PKGBUILD *.pkg.tar.zst
git add PKGBUILD .SRCINFO && git commit -m "Update to 0.0.9" && git push
```

Each `sha256sums` entry ends with a `# <asset>` comment, which `update-manifests.sh` uses to match hashes. Keep those comments when you edit the file.
