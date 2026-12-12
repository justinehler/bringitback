# Contributing to BringItBack

Thanks for stopping by. You're welcome to do just about anything with this project — open bug reports, report weird filesystem edge cases, submit pull requests, add or fix translations, improve docs, or fork it and build your own thing. There's no CLA and no heavy process.

## Ways to Help

- **Bug reports & real-world drive edge cases:** Filesystems in the wild are messy. If a scan misses files, misreads a format, or hits a crash on a specific drive or disk image, opening an issue with the details helps a lot.
- **Code & pull requests:** Fixes, new filesystem/container/carver support, performance improvements, and UI polish are all welcome. For larger changes, feel free to open an issue or discussion first so we can make sure we're not stepping on each other's toes.
- **Translations:** The desktop app ships with 44 locales under `apps/desktop/src/i18n/locales/`. Native-speaker fixes and phrasing improvements are always appreciated.
- **Ideas & questions:** Use [GitHub Discussions](https://github.com/justinehler/bringitback/discussions) for general questions, recovery troubleshooting, or open-ended ideas.

## Privacy Note for Issues

Please **do not** attach real disk images, personal recovered files, or unredacted directory listings containing sensitive filenames to public GitHub issues. Synthetic test images, small scrubbed hex excerpts, or the app's diagnostic bundle (with anything sensitive removed) are much safer.

## A Few Guardrails

BringItBack is a data recovery tool, so a handful of invariants matter across every PR:

1. **Strictly read-only on source media:** Never open a source disk or disk image for writing. Recovery export must continue refusing to write onto the source device.
2. **Safe Rust in `crates/`:** Core crates enforce `#![forbid(unsafe_code)]` and bounds-checked, panic-free parsing on untrusted disk bytes. Keep MSRV compatibility with **Rust 1.88**.
3. **Keep tests lightweight in git:** Prefer generating synthetic disk images in tests rather than committing large binary fixtures.
4. **Desktop localization:** Add new user-facing English strings to `apps/desktop/src/i18n/locales/en.json` and run `node apps/desktop/scripts/check-locales.mjs --all` when touching locale files.

## Local Development

### Rust workspace (engine, drivers, CLI)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Desktop app (`apps/desktop`)

```sh
cd apps/desktop
pnpm install
pnpm exec tsc --noEmit
pnpm run build
node scripts/check-locales.mjs --all
```

To run the desktop UI in mock mode (no root privileges or raw disk needed):

```sh
cd apps/desktop
pnpm run dev
```

For a full Tauri desktop dev build:

```sh
cd apps/desktop
pnpm run tauri dev
```

See [docs/architecture.md](docs/architecture.md) for where everything lives.
