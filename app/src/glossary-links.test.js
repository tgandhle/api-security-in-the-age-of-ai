import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { glossaryIds, definitionsFor, scriptJson } from "./glossary-links.js";

const root = new URL("../../content/", import.meta.url);
const terms = JSON.parse(readFileSync(new URL("pages.json", root), "utf8")).glossary.terms;
const lessons = readdirSync(new URL("lessons/", root))
  .filter((f) => f.endsWith(".json"))
  .map((f) => [f, JSON.parse(readFileSync(new URL("lessons/" + f, root), "utf8"))]);

test("glossary ids are read from links, each once, in order", () => {
  const html = '<a href="../../glossary/index.html#pkce">PKCE</a> and ' +
    '<a href="../../glossary/index.html#access-token">a</a> <a href="../../glossary/index.html#pkce">again</a> ' +
    '<a href="https://example.com/#pkce">not ours</a>';
  assert.deepEqual(glossaryIds(html), ["pkce", "access-token"]);
});

test("every glossary link in every lesson has a definition", () => {
  const known = new Set(terms.map((t) => t.id));
  const missing = [];
  for (const [file, record] of lessons) {
    for (const block of record.blocks) {
      for (const id of glossaryIds(block.html)) if (!known.has(id)) missing.push(file + ": " + id);
    }
  }
  assert.deepEqual(missing, []);
  assert.ok(lessons.length === 38, "38 lessons read");
});

test("a lesson carries only the definitions it links to", () => {
  const [, record] = lessons.find(([f]) => f === "oauth-basics.json");
  const defs = definitionsFor(record.blocks, terms);
  const linked = new Set(record.blocks.flatMap((b) => glossaryIds(b.html)));
  assert.deepEqual(new Set(Object.keys(defs)), linked);
  assert.ok(Object.keys(defs).length < terms.length);
  assert.equal(defs.pkce.term, terms.find((t) => t.id === "pkce").term);
});

test("the JSON cannot close its script element", () => {
  const out = scriptJson({ x: { term: "a", definition: "</script><script>alert(1)</script><!--" } });
  assert.ok(!out.includes("<"));
  assert.deepEqual(JSON.parse(out), { x: { term: "a", definition: "</script><script>alert(1)</script><!--" } });
});
