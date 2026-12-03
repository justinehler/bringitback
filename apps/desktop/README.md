# BringItBack desktop

The cross-platform desktop app for BringItBack: Tauri v2, React 19, TypeScript and Tailwind CSS v4.

## Run the UI in a browser

No recovery engine or system libraries needed. The bridge detects that it is not inside Tauri and loads a sample backend with realistic drives, scans, previews and recovery jobs.

```sh
pnpm install
pnpm dev          # http://localhost:1420
```

Other scripts: `pnpm typecheck`, `pnpm build` (typecheck + production bundle in `dist/`), `pnpm preview`.

Sample-data notes:

- Samsung T7 Shield › Media Archive is the richest volume: deleted wedding folder, APFS checkpoints, partial files, PDFs, code, audio and video.
- "Encrypted Vault" unlocks with any password of 4+ characters except `wrong`, or any 24-character recovery key.
- SanDisk Extreme PRO shows the quick-formatted card flow: run Deep Scan & Carve to see lost folders and carved photos.
- Apple SSD AP1024Z shows the TRIM advisory and snapshot-protected files.
- Choosing "Media Archive › Recovered" as a destination for a T7 scan demonstrates the same-drive guard.

## Run inside Tauri

Requires Rust and the [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/) (on Linux: `libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`).

```sh
pnpm tauri dev
pnpm tauri build   # dmg, nsis, msi, deb, rpm depending on the host OS
```

Until `bib-engine` is wired in, engine-backed commands return `engineUnavailable` and the UI shows that message instead of sample data.

## Layout

```
src/
  api/types.ts        Wire types, mirrored by src-tauri/src/models.rs
  api/bridge.ts       BibBridge interface, Tauri implementation, environment detection
  api/mock/           Sample backend for browser mode (code-split, never loaded in Tauri)
  state/              Zustand store, derived selectors (listing, tri-state folder selection)
  screens/home/       Drives, partitions, encryption and advisories
  screens/workspace/  Scan strip, sidebar views and folder tree, file browser, preview and inspector
  modals/             Unlock, safe recovery, disk imager, command palette
src-tauri/
  src/commands.rs     IPC commands matching bridge.ts
  src/models.rs       serde models (camelCase JSON, same tags as the TS unions)
  src/preview.rs      bib-preview:// protocol for thumbnails and media bytes
```

## Bridge contract

- Commands are invoked with camelCase arguments and return `Result<T, BridgeError>`; errors serialize as `{ code, message }`.
- Scan updates are emitted on `bib://scan/<sessionId>` as `ScanEvent` (`progress`, `entries`, `reset`). Recovery and imaging progress use `bib://recovery/<jobId>` and `bib://imaging/<jobId>`.
- Media is served from `bib-preview:file/<session>/<entry>` and `thumb/<session>/<entry>?size=N`; the UI converts these with `convertFileSrc`.

## Wiring the engine

1. Add `apps/desktop/src-tauri` to the root workspace `members`.
2. Uncomment the `bib-engine` dependency in `src-tauri/Cargo.toml`.
3. Replace each `not_wired()` in `commands.rs` and the 501 response in `preview.rs` with engine calls.

## Shortcuts

| Keys | Action |
| --- | --- |
| ⌘K / Ctrl+K | Search files, drives and actions |
| ⌘I / Ctrl+I | Show or hide the inspector |
| ⌘F / Ctrl+F | Filter the file list |
| ↑ ↓, Space, Enter | Move, select, open folder |
| ⌘A / Ctrl+A | Select everything in the list |
