"use strict";
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "text") n.textContent = v;
      else if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k != null) n.append(k.nodeType ? k : document.createTextNode(k));
    return n;
  };
  const REAL = new Set(["OBSERVED", "DOCUMENTED"]);
  const cap = s => s.charAt(0).toUpperCase() + s.slice(1);

  let D, CATS, VBYCAT = {}, CVES = { stops: {}, cves: {} }, arch = null;
  const state = { cats: new Set(), fixes: new Set() };

  // ---------- state in the URL, so a stack can be shared ----------
  function readHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    const a = D.architectures.find(x => x.key === p.get("a"));
    state.cats = new Set((p.get("c") || "").split(",").filter(k => CATS[k]));
    state.fixes = new Set((p.get("f") || "").split(",").filter(Boolean));
    return a || null;
  }
  function writeHash() {
    if (!arch) return;
    const p = new URLSearchParams({ a: arch.key });
    if (state.cats.size) p.set("c", [...state.cats].sort().join(","));
    if (state.fixes.size) p.set("f", [...state.fixes].sort().join(","));
    history.replaceState(null, "", "#" + p.toString());
  }

  const covered = h => (h.gap ? state.fixes.has(h.id) : h.cats.some(c => state.cats.has(c)));

  // ---------- step 1: architecture cards ----------
  function renderArchs() {
    const g = $("#arch-grid");
    g.replaceChildren(...D.architectures.map(a => {
      const real = a.hops.filter(h => h.ev === "OBSERVED").length;
      const gaps = a.hops.filter(h => h.gap).length;
      return el("button", { type: "button", class: "sb-arch", role: "listitem", "aria-pressed": String(arch === a), "data-key": a.key, onclick: () => pick(a, true) },
        el("h3", { text: a.name }),
        el("p", { text: a.blurb }),
        el("div", { class: "sb-meta" }, `${a.hops.length} stops · `, el("b", { text: `real leaks or attacks at ${real}` }), gaps ? ` · no protection at ${gaps}` : ""));
    }));
  }

  function pick(a, scroll) {
    if (arch !== a) { state.cats.clear(); state.fixes.clear(); }
    arch = a;
    document.querySelectorAll(".sb-arch").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.key === a.key)));
    $("#builder").hidden = false;
    renderJourney(); renderStack(); writeHash();
    if (scroll) $("#builder").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }

  // ---------- step 2: the journey ----------
  function renderJourney() {
    $("#journey-title").textContent = arch.name;
    const real = arch.hops.filter(h => REAL.has(h.ev)).length;
    $("#journey-lede").textContent = `${arch.blurb} Your data makes ${arch.hops.length} stops. At ${real} of them, someone outside your team can already read it, by the provider's own documentation or because it happened. Click any stop to see who, and what protects it.`;
    const stages = [];
    for (const h of arch.hops) {
      const last = stages[stages.length - 1];
      if (last && last.asset === h.asset) last.hops.push(h); else stages.push({ asset: h.asset, hops: [h] });
    }
    $("#journey").replaceChildren(...stages.map((s, i) => el("div", { class: "sb-stage" },
      el("span", { class: "sb-packet", style: `animation-delay:${(i % 4) * 0.7}s`, "aria-hidden": "true" }),
      el("div", { class: "sb-stage-h", text: s.asset }),
      el("div", { class: "sb-hops" }, s.hops.map(hopCard)))));
  }

  function hopCard(h) {
    const ok = covered(h);
    const tags = [];
    if (ok) tags.push(el("span", { class: "sb-tag sb-tag-ok", text: "covered" }));
    else if (h.gap) tags.push(el("span", { class: "sb-tag sb-tag-gap", text: "no protection" }));
    const at = arch.hops.indexOf(h);
    if (arch.hops.some((x, i) => i < at && x.party === h.party && x.step === h.step)) tags.unshift(el("span", { class: "sb-tag", text: "additional risk" }));
    if (h.incidents.length) tags.push(el("span", { class: "sb-tag sb-tag-inc", text: h.incidents.length === 1 ? "1 incident" : `${h.incidents.length} incidents` }));
    const cv = CVES.stops[h.id];
    if (cv) tags.push(el("span", { class: "sb-tag sb-tag-cve", text: cv.length === 1 ? "1 CVE" : `${cv.length} CVEs` }));
    return el("button", { type: "button", class: `sb-hop ev-b-${h.ev}${ok ? " is-covered" : ""}`, "data-hop": h.id, title: h.ev_label, onclick: () => openHop(h) },
      el("span", { class: "sb-hop-party", text: cap(h.party) }),
      el("span", { class: "sb-hop-step", text: cap(h.step) }),
      tags.length ? el("span", { class: "sb-hop-tags" }, tags) : null);
  }

  function refreshCards() {
    document.querySelectorAll(".sb-hop").forEach(b => {
      const h = arch.hops.find(x => x.id === b.dataset.hop);
      b.replaceWith(hopCard(h));
    });
  }

  // ---------- your stack ----------
  function renderStack() {
    const counts = {};
    for (const h of arch.hops) for (const c of h.cats) counts[c] = (counts[c] || 0) + 1;
    const cats = Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
    $("#cat-toggles").replaceChildren(...cats.map(c => el("li", {},
      el("button", { type: "button", class: "sb-toggle", "aria-pressed": String(state.cats.has(c)), title: CATS[c].desc, onclick: () => toggle(state.cats, c) },
        el("span", { class: "sb-check", "aria-hidden": "true" }),
        el("span", { text: CATS[c].name }),
        el("span", { class: "sb-count", text: `${counts[c]} stop${counts[c] > 1 ? "s" : ""}` })))));
    const gaps = arch.hops.filter(h => h.gap);
    $("#fix-toggles").replaceChildren(...(gaps.length ? gaps.map(h => el("li", {},
      el("button", { type: "button", class: "sb-toggle", "aria-pressed": String(state.fixes.has(h.id)), onclick: () => toggle(state.fixes, h.id) },
        el("span", { class: "sb-check", "aria-hidden": "true" }),
        el("span", { text: h.fix })))) : [el("li", { class: "sb-small", text: "None here. Every documented stop in this build has at least one kind of product." })]));
    renderScore();
  }

  function toggle(set, k) {
    set.has(k) ? set.delete(k) : set.add(k);
    renderStack(); refreshCards(); writeHash();
  }

  function renderScore() {
    const real = arch.hops.filter(h => REAL.has(h.ev));
    const done = real.filter(covered).length;
    const pct = real.length ? Math.round((100 * done) / real.length) : 0;
    const C = 2 * Math.PI * 50, ring = $("#ring");
    ring.style.strokeDasharray = C; ring.style.strokeDashoffset = C * (1 - pct / 100);
    $("#score-pct").textContent = pct + "%";
    $("#score-detail").textContent = `${done} of ${real.length} known exposures covered`;
    const left = real.filter(h => !covered(h));
    const obs = left.filter(h => h.ev === "OBSERVED").length;
    $("#score-note").textContent = !left.length
      ? "Every known exposure in this build has a protection or a fix. Covered means something exists for it, not that it's tested or safe."
      : obs ? `${obs} uncovered stop${obs > 1 ? "s have" : " has"} already been exploited or leaked somewhere. Start there.`
        : "The uncovered stops are documented by providers but haven't made the news yet.";
  }

  // ---------- hop detail ----------
  function openHop(h) {
    const body = $("#drawer-body");
    const kids = [
      el("span", { class: `sb-ev-badge ev-${h.ev}`, text: h.ev_label }),
      el("h3", { text: cap(h.party) }),
      el("p", {}, el("strong", { text: "What happens here: " }), `${h.step} (${h.asset}).`),
      el("h4", { text: "What can go wrong here" }),
      el("p", { text: cap(h.exposure) + "." }),
    ];
    if (h.cite) kids.push(el("p", { class: "sb-small" }, "Source: ", el("a", { href: h.cite, rel: "noopener", target: "_blank", text: new URL(h.cite).hostname.replace(/^www\./, "") })));
    if (h.incidents.length) {
      kids.push(el("h4", { text: "When it happened" }),
        el("ul", {}, h.incidents.map(i => el("li", {}, el("a", { href: i.url, rel: "noopener", target: "_blank", text: i.name }), ` (${i.date.slice(0, 7)})`))));
    }
    const cv = CVES.stops[h.id];
    if (cv) {
      const used = cv.filter(id => CVES.cves[id][3]).length;
      const row = id => {
        const [date, product, score, kev, text] = CVES.cves[id];
        return el("li", {},
          el("a", { href: `https://nvd.nist.gov/vuln/detail/${id}`, rel: "noopener", target: "_blank", text: id }),
          ` ${product}, ${date.slice(0, 7)}${score == null ? "" : `, severity ${score}`}`,
          kev ? el("span", { class: "sb-tag sb-tag-gap", text: "exploited" }) : null,
          el("span", { text }));
      };
      kids.push(el("h4", { text: "Known flaws in software that runs here" }),
        el("p", { class: "sb-small", text: `${cv.length} published vulnerabilit${cv.length === 1 ? "y" : "ies"} since 2023 in the open-source and vendor software commonly used at this stop${used ? `, ${used} of them on the U.S. government's list of flaws attackers have used` : ""}. A flaw on this list was found and reported. Most were fixed in a later version.` }),
        el("ul", { class: "sb-cves" }, cv.slice(0, 5).map(row)),
        cv.length > 5 ? el("details", { class: "sb-cves-more" }, el("summary", { text: `Show ${cv.length - 5} more` }), el("ul", { class: "sb-cves" }, cv.slice(5).map(row))) : null);
    }
    kids.push(el("h4", { text: "What protects it" }));
    if (h.gap) {
      const on = state.fixes.has(h.id);
      kids.push(el("div", { class: "sb-gapbox" },
        el("p", {}, el("strong", { text: "No product closes this. " }), "The exposure comes from a choice: a provider's setting, your own configuration, or a contract. Here's what does close it:"),
        el("p", { text: h.fix }),
        el("button", { type: "button", class: "sb-btn sb-mini", onclick: () => { toggle(state.fixes, h.id); openHop(h); } }, on ? "Remove from my stack" : "Add this fix to my stack")));
    } else if (!h.cats.length) {
      kids.push(el("p", { text: "No product on the map lists this stop. It hasn't been seen or documented in practice yet, so few companies sell against it." }));
    } else {
      kids.push(...h.cats.map(c => {
        const on = state.cats.has(c);
        const vs = VBYCAT[c] || [];
        return el("div", { class: "sb-catbox" },
          el("div", { class: "sb-catbox-h" }, el("strong", { text: CATS[c].name }),
            el("button", { type: "button", class: `sb-btn sb-mini${on ? "" : " sb-btn-primary"}`, onclick: () => { toggle(state.cats, c); openHop(h); } }, on ? "Remove" : "Add to my stack")),
          el("p", { text: CATS[c].desc }),
          el("div", { class: "sb-chips" }, vs.slice(0, 12).map(v => el("a", { class: "sb-chip", href: v.url, rel: "noopener", target: "_blank", title: v.desc, text: v.name })),
            vs.length > 12 ? el("a", { class: "sb-chip", href: "#dir-h", onclick: () => closeDrawer(), text: `+${vs.length - 12} more` }) : null));
      }));
      kids.push(el("p", { class: "sb-small", text: "Companies appear in a category based on what they say their product does. Listing isn't endorsement." }));
    }
    body.replaceChildren(...kids);
    const d = $("#drawer"); d.hidden = false; $("#drawer-close").focus();
  }
  function closeDrawer() { $("#drawer").hidden = true; }

  // ---------- step 3: directory ----------
  function renderDirectory(q = "") {
    const t = q.trim().toLowerCase();
    const cards = Object.entries(CATS).map(([k, c]) => {
      const vs = (VBYCAT[k] || []).filter(v => !t || v.name.toLowerCase().includes(t) || v.desc.toLowerCase().includes(t) || c.name.toLowerCase().includes(t));
      if (t && !vs.length && !c.name.toLowerCase().includes(t)) return null;
      return el("article", { class: "sb-dir-card" },
        el("h3", { text: c.name }),
        el("p", { text: c.desc }),
        el("details", t ? { open: true } : {},
          el("summary", { text: `${vs.length} compan${vs.length === 1 ? "y" : "ies"}` }),
          el("ul", { class: "sb-vlist" }, vs.map(v => el("li", {}, el("a", { href: v.url, rel: "noopener", target: "_blank", text: v.name }), el("span", { text: v.desc }))))));
    }).filter(Boolean);
    $("#directory").replaceChildren(...(cards.length ? cards : [el("p", { class: "sb-small", text: "Nothing matches that search." })]));
  }

  // ---------- actions ----------
  async function copy(text, msg) {
    try { await navigator.clipboard.writeText(text); $("#toast").textContent = msg; }
    catch { $("#toast").textContent = "Couldn't copy. Your browser blocked the clipboard."; }
    setTimeout(() => { $("#toast").textContent = ""; }, 3000);
  }
  function checklist() {
    const lines = [`My AI data stack: ${arch.name}`, ""];
    const cats = [...state.cats];
    if (cats.length) { lines.push("Protections:"); cats.forEach(c => lines.push(`- ${CATS[c].name}`)); lines.push(""); }
    const fixes = arch.hops.filter(h => h.gap);
    if (fixes.length) { lines.push("Fixes no product sells:"); fixes.forEach(h => lines.push(`[${state.fixes.has(h.id) ? "x" : " "}] ${h.fix}`)); lines.push(""); }
    const open = arch.hops.filter(h => REAL.has(h.ev) && !covered(h));
    if (open.length) { lines.push("Still exposed:"); open.forEach(h => lines.push(`- ${cap(h.party)}: ${h.exposure}`)); lines.push(""); }
    lines.push(location.href);
    return lines.join("\n");
  }

  async function init() {
    D = await (await fetch("/ai-data-stack/data.json")).json();
    CATS = D.categories;
    for (const v of D.vendors) for (const c of v.cats) (VBYCAT[c] = VBYCAT[c] || []).push(v);
    $("#as-of").textContent = D.as_of;
    fetch("/ai-data-stack/cves.json").then(r => r.json()).then(j => { CVES = j; if (arch) refreshCards(); }).catch(() => {});
    const fromHash = readHash();
    renderArchs(); renderDirectory();
    if (fromHash) {
      const saved = { cats: new Set(state.cats), fixes: new Set(state.fixes) };
      arch = fromHash; state.cats = saved.cats; state.fixes = saved.fixes;
      pick(fromHash, false);
    }
    $("#dir-search").addEventListener("input", e => renderDirectory(e.target.value));
    $("#share-btn").addEventListener("click", () => copy(location.href, "Link copied. Anyone who opens it sees your stack."));
    $("#checklist-btn").addEventListener("click", () => copy(checklist(), "Checklist copied."));
    $("#reset-btn").addEventListener("click", () => { state.cats.clear(); state.fixes.clear(); renderStack(); refreshCards(); writeHash(); });
    $("#drawer-close").addEventListener("click", closeDrawer);
    $("#drawer").addEventListener("click", e => { if (e.target.id === "drawer") closeDrawer(); });
    document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });
  }
  init();
})();
