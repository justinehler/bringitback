import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { applyLanguagePref } from "@/i18n";
import { MOD, detectPlatform, getRevealLabel, isMac, isWindows, modKey, modKeyFor, revealLabelFor } from "./platform";

describe("platform OS detection helpers", () => {
  it("classifies macOS, iOS, Windows, Linux, and empty user agents accurately", () => {
    assert.deepEqual(detectPlatform("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) MacIntel"), {
      isMac: true,
      isWindows: false,
      mod: "⌘",
    });
    assert.deepEqual(detectPlatform("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) iPhone"), {
      isMac: true,
      isWindows: false,
      mod: "⌘",
    });
    assert.deepEqual(detectPlatform("Mozilla/5.0 (iPad; CPU OS 18_0) iPad"), {
      isMac: true,
      isWindows: false,
      mod: "⌘",
    });
    assert.deepEqual(detectPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Win32"), {
      isMac: false,
      isWindows: true,
      mod: "Ctrl",
    });
    assert.deepEqual(detectPlatform("Mozilla/5.0 (X11; Linux x86_64) Linux x86_64"), {
      isMac: false,
      isWindows: false,
      mod: "Ctrl",
    });
    assert.deepEqual(detectPlatform(""), {
      isMac: false,
      isWindows: false,
      mod: "Ctrl",
    });
    // Mac takes precedence so isMac and isWindows are mutually exclusive.
    const hybrid = detectPlatform("Macintosh WindowServer");
    assert.equal(hybrid.isMac, true);
    assert.equal(hybrid.isWindows, false);
  });

  it("maps modifier keys per platform (metaKey on Mac, ctrlKey on Windows/Linux)", () => {
    assert.equal(modKeyFor({ isMac: true }, { metaKey: true, ctrlKey: false }), true);
    assert.equal(modKeyFor({ isMac: true }, { metaKey: false, ctrlKey: true }), false);
    assert.equal(modKeyFor({ isMac: false }, { metaKey: true, ctrlKey: false }), false);
    assert.equal(modKeyFor({ isMac: false }, { metaKey: false, ctrlKey: true }), true);

    // Module-level exports stay internally consistent with the host runtime.
    assert.equal(MOD, isMac ? "⌘" : "Ctrl");
    assert.equal(modKey({ metaKey: true, ctrlKey: false }), isMac);
    assert.equal(modKey({ metaKey: false, ctrlKey: true }), !isMac);
  });

  it("returns localized file-manager reveal labels for Finder, Explorer, and Files", async () => {
    try {
      await applyLanguagePref("en");
      assert.equal(revealLabelFor({ isMac: true, isWindows: false }), "Show in Finder");
      assert.equal(revealLabelFor({ isMac: false, isWindows: true }), "Show in File Explorer");
      assert.equal(revealLabelFor({ isMac: false, isWindows: false }), "Show in Files");
      assert.equal(getRevealLabel(), revealLabelFor({ isMac, isWindows }));

      // Switching locale updates the reveal label dynamically.
      await applyLanguagePref("de");
      const deFinder = revealLabelFor({ isMac: true, isWindows: false });
      assert.notEqual(deFinder, "Show in Finder");
      assert.ok(deFinder.length > 0);
    } finally {
      await applyLanguagePref("en");
    }
  });
});
