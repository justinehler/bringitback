import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { between, chance, hashString, intBetween, pick, rng } from "./seeded";

describe("seeded deterministic PRNG helpers", () => {
  it("hashes strings deterministically to unsigned 32-bit integers", () => {
    // FNV-1a 32-bit offset basis for empty string.
    assert.equal(hashString(""), 2166136261);
    const h1 = hashString("bringitback");
    const h2 = hashString("bringitback");
    const h3 = hashString("bringitback!");
    assert.equal(h1, h2);
    assert.notEqual(h1, h3);
    assert.ok(Number.isInteger(h1) && h1 >= 0 && h1 <= 0xffffffff);
    // Unicode / non-ASCII strings hash cleanly without NaN or negative values.
    const hu = hashString("العربية-日本語-🚀");
    assert.ok(Number.isInteger(hu) && hu >= 0 && hu <= 0xffffffff);
  });

  it("produces identical sequences for equal seeds and distinct sequences for different seeds", () => {
    const a = rng("scan-42");
    const b = rng("scan-42");
    const c = rng("scan-43");
    const seqA = Array.from({ length: 20 }, () => a());
    const seqB = Array.from({ length: 20 }, () => b());
    const seqC = Array.from({ length: 20 }, () => c());
    assert.deepEqual(seqA, seqB);
    assert.notDeepEqual(seqA, seqC);

    // Numeric seed matches its unsigned 32-bit equivalent and stays in [0, 1).
    const n1 = rng(12345);
    const n2 = rng(12345);
    const neg = rng(-1);
    const maxU32 = rng(0xffffffff);
    assert.equal(n1(), n2());
    assert.equal(neg(), maxU32());
    for (let i = 0; i < 1000; i++) {
      const v = n1();
      assert.ok(v >= 0 && v < 1, `out of [0, 1): ${v}`);
    }
  });

  it("bounds between, intBetween (inclusive), pick, and chance accurately", () => {
    const r = rng(99);
    for (let i = 0; i < 200; i++) {
      const f = between(r, -5, 10);
      assert.ok(f >= -5 && f < 10);
    }

    // intBetween covers both min and max endpoints inclusively.
    const seen = new Set<number>();
    const rInt = rng("endpoints");
    for (let i = 0; i < 200; i++) {
      const n = intBetween(rInt, 3, 6);
      assert.ok(Number.isInteger(n) && n >= 3 && n <= 6);
      seen.add(n);
    }
    assert.deepEqual([...seen].sort((a, b) => a - b), [3, 4, 5, 6]);
    assert.equal(intBetween(rInt, 7, 7), 7);

    const items = ["alpha", "beta", "gamma"] as const;
    const picked = new Set<string>();
    for (let i = 0; i < 100; i++) picked.add(pick(rInt, items));
    assert.equal(picked.size, 3);

    // chance(r, 0) is always false, chance(r, 1) is always true.
    for (let i = 0; i < 50; i++) {
      assert.equal(chance(rInt, 0), false);
      assert.equal(chance(rInt, 1), true);
    }
  });
});
