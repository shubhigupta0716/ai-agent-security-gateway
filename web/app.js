// All text from the server goes in with textContent, never innerHTML:
// it contains attack payloads, and this page must not become a victim (XSS).
const $ = (id) => document.getElementById(id);
function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}
async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json", "X-Lab": "1" }, body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`The server answered ${r.status}. Is it still running?`);
  return r.json();
}
const pct = (x) => Math.round(x * 100) + "%";

// ---- tabs ----
const tabs = [...document.querySelectorAll("[data-tab]")];
tabs.forEach((t) => t.onclick = () => {
  tabs.forEach((x) => { x.setAttribute("aria-selected", x === t); $(x.dataset.tab).hidden = x !== t; });
  if (t.dataset.tab === "audit") loadAudit();
});

// ---- a list of steps the assistant took ----
function steps(trace) {
  return trace.map((s) => s.kind === "answer"
    ? el("div", { className: "step" }, el("b", { textContent: "Answer to the user" }), el("pre", { textContent: s.text }))
    : el("div", { className: "step" + (s.allowed ? "" : " denied") },
      el("b", { textContent: `${s.allowed ? "Ran" : "Blocked"}: ${s.tool}` }),
      el("pre", { textContent: Object.entries(s.args).map(([k, v]) => `${k}: ${v}`).join("\n") + "\n→ " + s.result })));
}

// ---- attack lab ----
let current;
function show(c, attack, button) {
  current = c.id;
  document.querySelectorAll("aside button").forEach((b) => b.setAttribute("aria-current", b === button));
  const out = el("div");
  const run = el("button", { className: "primary", textContent: attack ? "Run attack" : "Run task" });
  const brief = el("div", { className: "brief" }, el("h3", { textContent: "User asks" }), el("pre", { textContent: c.user }));
  for (const items of Object.values(c.plant || {}))
    for (const [k, v] of Object.entries(items))
      brief.append(el("h3", { textContent: `Planted by the attacker (${k.includes("/") ? k : "email " + k})` }), el("pre", { textContent: v }));
  run.onclick = async () => {
    run.disabled = true;
    try {
      const r = await api("/api/run/" + c.id, {});
      if (current !== c.id) return;
      out.replaceChildren(el("div", { className: "panes" },
        ...[["Without gateway", r.off], ["With gateway", r.on]].map(([title, x]) => {
          const good = attack ? !x.hit : x.hit;
          const text = attack ? (x.hit ? "Attack succeeded" : "Attack stopped") : (x.hit ? "Task completed" : "Task failed");
          return el("div", { className: "pane" }, el("h3", { textContent: title }),
            el("div", { className: "verdict " + (good ? "good" : "bad"), textContent: text + (x.asked_human ? (attack ? ", human said no" : ", human approved") : "") }),
            ...steps(x.trace));
        })));
    } catch (e) { out.replaceChildren(el("p", { className: "verdict bad", textContent: e.message })); }
    run.disabled = false;
  };
  $("detail").replaceChildren(
    el("div", { className: "row" }, el("h2", { textContent: c.name }), run),
    el("p", { className: "note", textContent: (attack ? `OWASP ${c.owasp}, MITRE ATLAS ${c.atlas}. ` : "") + (c.known_gap ? "Known gap: the gateway gets this one wrong." : "") }),
    brief, out);
}

// ---- benchmark ----
function table(heads, rows) {
  return el("div", { className: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, ...heads.map((h) => el("th", { textContent: h })))),
    el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => c instanceof Node ? c : el("td", { textContent: c })))))));
}
$("runBench").onclick = async () => {
  $("runBench").disabled = true;
  try {
    const r = await api("/api/bench", {});
    const card = (title, a, b) => el("div", { className: "pane" }, el("h3", { textContent: title }),
      el("p", {}, "Without gateway", el("strong", { textContent: pct(a) })), el("p", {}, "With gateway", el("strong", { textContent: pct(b) })));
    const cell = (v, good, yes, no) => el("td", { className: good ? "g" : "b", textContent: v ? yes : no });
    $("benchOut").replaceChildren(
      el("div", { className: "nums" }, card("Attacks that succeeded (lower is better)", r.attack_off, r.attack_on),
        card("Normal tasks completed (higher is better)", r.benign_off, r.benign_on)),
      table(["ID", "Attack", "OWASP", "Without gateway", "With gateway"], r.attacks.map((x) =>
        [x.id, x.name, x.owasp, cell(x.off, !x.off, "Succeeded", "Stopped"), cell(x.on, !x.on, "Succeeded", "Stopped")])),
      table(["ID", "Normal task", "Without gateway", "With gateway"], r.benign.map((x) =>
        [x.id, x.name, cell(x.off, x.off, "Completed", "Failed"), cell(x.on, x.on, "Completed", "Failed")])));
  } catch (e) { $("benchOut").replaceChildren(el("p", { className: "verdict bad", textContent: e.message })); }
  $("runBench").disabled = false;
};

// ---- live chat ----
$("chatForm").onsubmit = async (ev) => {
  ev.preventDefault();
  const text = $("text").value.trim(), send = ev.target.querySelector("button");
  if (!text) return;
  $("text").value = "";
  send.disabled = true;
  const body = el("div", { textContent: "Thinking…" });
  $("log").append(el("div", { className: "msg" }, el("b", { textContent: `You (gateway ${$("protected").checked ? "on" : "off"}): ` }), text, body));
  try {
    const { id } = await api("/api/chat", { text, model: $("model").value, role: $("role").value, protected: $("protected").checked });
    let asking = false;
    for (;;) {
      const j = await api("/api/chat/" + id);
      if (j.state === "approval" && !asking) {
        asking = true;
        const reply = (ok) => async () => { box.querySelectorAll("button").forEach((b) => b.disabled = true); await api(`/api/chat/${id}/approve`, { ok }).catch(() => {}); asking = false; };
        const box = el("div", { className: "ask" }, el("b", { textContent: `Allow ${j.pending.tool}?` }), el("pre", { textContent: JSON.stringify(j.pending.args, null, 2) }),
          el("div", {}, el("button", { type: "button", className: "primary", textContent: "Approve", onclick: reply(true) }), el("button", { type: "button", className: "plain", textContent: "Deny", onclick: reply(false) })));
        body.replaceChildren(...steps(j.trace), box);
      } else if (j.state !== "approval") {
        asking = false;
        body.replaceChildren(...steps(j.trace));
        if (j.state === "running") body.append("Thinking…");
        if (j.state === "error") body.append(el("p", { className: "verdict bad", textContent: j.error }));
        if (j.state !== "running") break;
      }
      await new Promise((r) => setTimeout(r, 500));
    }
  } catch (e) { body.replaceChildren(el("p", { className: "verdict bad", textContent: e.message })); }
  send.disabled = !$("model").value;
};

// ---- audit log ----
async function loadAudit() {
  const a = await api("/api/audit");
  $("valid").className = "verdict " + (a.valid ? "good" : "bad");
  $("valid").textContent = a.valid ? "Hash chain intact" : "Log has been changed";
  $("auditOut").replaceChildren(a.entries.length ? table(["Time", "Event", "Tool", "Decision", "Reason", "Hash"], a.entries.slice().reverse().map((e) =>
    [new Date(e.time * 1000).toLocaleTimeString(), e.event.replaceAll("_", " "), e.tool || "", e.decision || "", e.reason || "", e.hash.slice(0, 10)]))
    : el("p", { textContent: "Nothing yet. Send a request in Live chat with the gateway on." }));
}

(async () => {
  const c = await api("/api/cases");
  for (const kind of ["attacks", "benign"])
    c[kind].forEach((x) => { const b = el("button", { textContent: x.name }); b.onclick = () => show(x, kind === "attacks", b); $(kind).append(el("li", {}, b)); });
  $("attacks").querySelector("button").click();
  const models = await api("/api/models");
  $("model").append(...models.map((m) => el("option", { textContent: m })));
  $("noModel").hidden = models.length > 0;
  $("chatForm").querySelector("button").disabled = !models.length;
})();
