## Summary

<!-- What does this PR change and why? -->

## Checks

- [ ] Source media remains strictly read-only (if touching `crates/` or `apps/desktop/src-tauri/`)
- [ ] `cargo fmt --all --check` and relevant tests pass (or `tsc --noEmit` / `pnpm run build` for desktop UI)
- [ ] No large binary fixtures or private/sensitive test data included
