// Glossary terms in a lesson open as a small panel beside the term, so the
// reader keeps their place. The link itself is unchanged: with JavaScript
// off, in a browser without the popover attribute, or with a modified click
// (new tab, new window), it goes to the glossary page as before.
//
// The definitions come from the JSON Lesson.jsx writes into the page. The
// panel uses the popover attribute, so the browser closes it on Escape or a
// click outside, and keeps it above everything else on the page.

const NARROW = "(max-width: 640px)";
const GAP = 8;

export function initGlossaryPopover(doc = document, win = window) {
  const source = doc.getElementById("glossary-terms");
  const main = doc.getElementById("main-content");
  if (!source || !main) return null;
  if (!Object.prototype.hasOwnProperty.call(win.HTMLElement.prototype, "popover")) return null;
  let terms;
  try {
    terms = JSON.parse(source.textContent);
  } catch {
    return null;
  }

  const panel = doc.createElement("div");
  panel.id = "glossary-popover";
  panel.className = "glossary-popover";
  panel.setAttribute("popover", "auto");
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-labelledby", "glossary-popover-term");
  panel.tabIndex = -1;
  panel.innerHTML =
    '<p class="glossary-popover-term" id="glossary-popover-term"></p>' +
    '<div class="glossary-popover-definition"></div>' +
    '<p class="glossary-popover-more"><a href="">Open in the glossary</a></p>' +
    '<button type="button" class="glossary-popover-close" aria-label="Close definition">' +
    '<span aria-hidden="true">&times;</span></button>';
  doc.body.appendChild(panel);
  const title = panel.querySelector(".glossary-popover-term");
  const body = panel.querySelector(".glossary-popover-definition");
  const more = panel.querySelector(".glossary-popover-more a");
  let trigger = null;

  const idOf = (link) => decodeURIComponent(new URL(link.href, doc.baseURI).hash.slice(1));
  const links = [...main.querySelectorAll('a[href*="glossary/index.html#"]')]
    .filter((link) => terms[idOf(link)]);
  for (const link of links) {
    link.setAttribute("aria-haspopup", "dialog");
    link.setAttribute("aria-controls", panel.id);
    link.setAttribute("aria-expanded", "false");
  }

  function place() {
    panel.style.left = panel.style.top = "";
    if (!trigger || win.matchMedia(NARROW).matches) return;   // a sheet, from CSS
    const at = trigger.getBoundingClientRect();
    const box = panel.getBoundingClientRect();
    const below = at.bottom + GAP;
    const top = below + box.height <= win.innerHeight - GAP || at.top - GAP - box.height < GAP
      ? below : at.top - GAP - box.height;
    const left = Math.min(Math.max(at.left, GAP), win.innerWidth - box.width - GAP);
    panel.style.top = Math.round(top) + "px";
    panel.style.left = Math.round(left) + "px";
  }

  function open(link) {
    const entry = terms[idOf(link)];
    if (trigger && trigger !== link) trigger.setAttribute("aria-expanded", "false");
    trigger = link;
    title.innerHTML = entry.term;
    body.innerHTML = entry.definition;
    more.href = link.href;
    if (!panel.matches(":popover-open")) panel.showPopover();
    link.setAttribute("aria-expanded", "true");
    place();
    panel.focus({ preventScroll: true });
  }

  main.addEventListener("click", (event) => {
    const link = event.target.closest('a[href*="glossary/index.html#"]');
    if (!link || !links.includes(link)) return;
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    open(link);
  });
  panel.querySelector(".glossary-popover-close").addEventListener("click", () => panel.hidePopover());
  // beforetoggle, not toggle: it fires before the panel closes, so the term's
  // state is right the moment the panel is gone, not a task later.
  panel.addEventListener("beforetoggle", (event) => {
    if (event.newState !== "closed" || !trigger) return;
    const back = trigger;
    trigger = null;
    back.setAttribute("aria-expanded", "false");
    // Return focus to the term only if it was in the panel or nowhere, so a
    // click on something else keeps the focus it gave.
    const active = doc.activeElement;
    if (!active || active === doc.body || panel.contains(active)) back.focus({ preventScroll: true });
  });
  win.addEventListener("scroll", () => { if (trigger) place(); }, { passive: true });
  win.addEventListener("resize", () => { if (trigger) place(); });
  return panel;
}
