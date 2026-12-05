// Glossary links in lesson markup, and the definitions a lesson needs.
// Used at build time by Lesson.jsx and by the tests; the browser only reads
// the JSON the build writes into each lesson page.

const LINK = /href="[^"]*glossary\/index\.html#([A-Za-z0-9_-]+)"/g;

// The glossary ids a piece of lesson markup links to, each once, in order.
export function glossaryIds(html) {
  const ids = [];
  for (const hit of html.matchAll(LINK)) {
    if (!ids.includes(hit[1])) ids.push(hit[1]);
  }
  return ids;
}

// { id: { term, definition } } for every glossary id the blocks link to.
// An id with no definition is left out; the test suite fails on it.
export function definitionsFor(blocks, terms) {
  const byId = new Map(terms.map((t) => [t.id, t]));
  const out = {};
  for (const block of blocks) {
    for (const id of glossaryIds(block.html)) {
      const term = byId.get(id);
      if (term) out[id] = { term: term.term, definition: term.definition };
    }
  }
  return out;
}

// JSON that is safe inside a <script> element: no "</script>" or "<!--" can
// appear, because every "<" is written as an escape.
export function scriptJson(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c");
}
