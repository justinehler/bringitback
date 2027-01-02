import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { TOK_CLASS, highlight, type Lang, type Tok } from "./highlight";

function joinLine(tokens: Tok[]): string {
  return tokens.map((t) => t.t).join("");
}

describe("highlight tokenizer", () => {
  it("preserves exact line contents losslessly across every supported language", () => {
    const samples: Record<Lang, string> = {
      plain: "plain text\nsecond line\n",
      json: '{\n  "name": "bringitback",\n  "count": -42.5e+2,\n  "ok": true,\n  "nil": null\n}\n',
      typescript: '// comment\nexport async function run(x: MyType = "a\\"b"): Promise<void> {\n  const n = 42_000;\n}\n',
      rust: "// apfs\npub fn check(x: u64) -> Option<usize> {\n  let n = 1024usize;\n  Some(n)\n}\n",
      csv: "name,size,health\nphoto.jpg,4096,intact\ndoc.pdf,8192,partial\n",
      markdown: "# Title\n\n> quote\n\n- [x] item with `code`, **bold**, *em*, [link](https://example.com)\n| a | b |\n```ts\nconst x = 1;\n```\n",
    };

    for (const [lang, text] of Object.entries(samples) as Array<[Lang, string]>) {
      const expectedLines = text.replace(/\n$/, "").split("\n");
      const tokenized = highlight(text, lang);
      assert.equal(tokenized.length, expectedLines.length, `${lang}: line count`);
      tokenized.forEach((lineTokens, idx) => {
        assert.equal(joinLine(lineTokens), expectedLines[idx], `${lang}: lossless line ${idx}`);
        for (const tok of lineTokens) {
          if (tok.c !== undefined) {
            assert.ok(tok.c in TOK_CLASS, `${lang}: token class ${tok.c} exists in TOK_CLASS`);
          }
        }
      });
    }
  });

  it("tokenizes TypeScript and Rust keywords, types, comments, strings, numbers, and punctuation", () => {
    const ts = highlight('const x: Foo = "hi\\"there" + 12.5; // note', "typescript")[0]!;
    assert.ok(ts.some((t) => t.t === "const" && t.c === "kw"));
    assert.ok(ts.some((t) => t.t === "Foo" && t.c === "type"));
    assert.ok(ts.some((t) => t.t === '"hi\\"there"' && t.c === "str"));
    assert.ok(ts.some((t) => t.t === "12.5" && t.c === "num"));
    assert.ok(ts.some((t) => t.t === "// note" && t.c === "com"));
    assert.ok(ts.some((t) => t.t === "x" && t.c === undefined));

    const rs = highlight("pub struct Block(u64); // 4096u32\nlet v = 4096u32;", "rust");
    assert.ok(rs[0]!.some((t) => t.t === "pub" && t.c === "kw"));
    assert.ok(rs[0]!.some((t) => t.t === "struct" && t.c === "kw"));
    assert.ok(rs[0]!.some((t) => t.t === "Block" && t.c === "type"));
    assert.ok(rs[0]!.some((t) => t.t === "// 4096u32" && t.c === "com"));
    assert.ok(rs[1]!.some((t) => t.t === "4096u32" && t.c === "num"));
    // Rust keyword `pub` is not a TS keyword, and TS `interface` is not a Rust keyword.
    assert.equal(highlight("pub", "typescript")[0]![0]!.c, undefined);
    assert.equal(highlight("interface", "rust")[0]![0]!.c, undefined);
  });

  it("distinguishes JSON keys from string values and handles truncated/malformed JSON safely", () => {
    const line = highlight('{"key": "val", "num": -3.14e-2, "flag": false}', "json")[0]!;
    assert.ok(line.some((t) => t.t === '"key"' && t.c === "key"));
    assert.ok(line.some((t) => t.t === '"val"' && t.c === "str"));
    assert.ok(line.some((t) => t.t === "-3.14e-2" && t.c === "num"));
    assert.ok(line.some((t) => t.t === "false" && t.c === "kw"));

    // Unclosed string in a truncated preview must not hang or drop characters.
    const truncated = '{"partial": "unclosed';
    const toks = highlight(truncated, "json")[0]!;
    assert.equal(joinLine(toks), truncated);
  });

  it("highlights Markdown headings, quotes, fences, task lists, tables, and inline spans", () => {
    const md = [
      "## Heading",
      "> Quoted text",
      "- [x] Task with `code` and **bold** and *italic* and [site](https://x.test)",
      "1. Ordered item",
      "| col1 | col2 |",
      "```sh",
      "echo # not a heading",
      "```",
      "back to *inline*",
    ].join("\n");
    const lines = highlight(md, "markdown");
    assert.deepEqual(lines[0], [{ t: "## Heading", c: "h" }]);
    assert.deepEqual(lines[1], [{ t: "> Quoted text", c: "quote" }]);
    assert.equal(lines[2]![0]!.c, "list");
    assert.ok(lines[2]!.some((t) => t.t === "`code`" && t.c === "code"));
    assert.ok(lines[2]!.some((t) => t.t === "**bold**" && t.c === "em"));
    assert.ok(lines[2]!.some((t) => t.t === "*italic*" && t.c === "em"));
    assert.ok(lines[2]!.some((t) => t.t === "[site](https://x.test)" && t.c === "link"));
    assert.equal(lines[3]![0]!.c, "list");
    assert.ok(lines[4]!.some((t) => t.t === "|" && t.c === "punct"));
    assert.deepEqual(lines[5], [{ t: "```sh", c: "punct" }]);
    assert.deepEqual(lines[6], [{ t: "echo # not a heading", c: "code" }]);
    assert.deepEqual(lines[7], [{ t: "```", c: "punct" }]);
    assert.ok(lines[8]!.some((t) => t.t === "*inline*" && t.c === "em"));
  });

  it("highlights CSV headers as keys and alternates data columns", () => {
    const rows = highlight("a,b,c\n1,2,3", "csv");
    assert.deepEqual(rows[0], [
      { t: "a", c: "key" },
      { t: ",", c: "punct" },
      { t: "b", c: "key" },
      { t: ",", c: "punct" },
      { t: "c", c: "key" },
    ]);
    assert.deepEqual(rows[1], [
      { t: "1", c: undefined },
      { t: ",", c: "punct" },
      { t: "2", c: "col" },
      { t: ",", c: "punct" },
      { t: "3", c: undefined },
    ]);
  });

  it("bypasses syntax highlighting on payloads > 64 KiB and minified lines > 2000 chars", () => {
    const huge = `const a = 1;\n`.repeat(6000); // > 64 KiB
    const hugeOut = highlight(huge, "typescript");
    assert.equal(hugeOut.length, 6000);
    assert.deepEqual(hugeOut[0], [{ t: "const a = 1;" }]);

    const longLine = "const " + "x".repeat(2005) + " = 1;";
    const longOut = highlight(`${longLine}\nconst y = 2;`, "typescript");
    assert.deepEqual(longOut[0], [{ t: longLine }]);
    assert.ok(longOut[1]!.some((t) => t.t === "const" && t.c === "kw"));

    // Empty input produces a single empty plain line.
    assert.deepEqual(highlight("", "plain"), [[{ t: "" }]]);
  });
});
