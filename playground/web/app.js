import { examples } from "./examples.js";

const $ = (id) => document.getElementById(id);
const STORE = "goremote.workspace.v1";

// ---------- storage (best effort: private windows may block it) ----------
function load() {
  try {
    const raw = localStorage.getItem(STORE);
    if (raw) return JSON.parse(raw);
  } catch { /* ignore */ }
  return null;
}
function save() {
  try { localStorage.setItem(STORE, JSON.stringify(ws)); } catch { /* ignore */ }
}

const ws = load() ?? {
  user: Math.random().toString(16).slice(2, 6),
  files: { "hello.go": examples[0].code },
  current: "hello.go",
};
if (!ws.files[ws.current]) ws.current = Object.keys(ws.files)[0];

// ---------- editor (CodeMirror, with a textarea fallback) ----------
let editor = {
  get: () => "",
  set: () => {},
  goto: () => {},
  focus: () => {},
};

async function setupEditor() {
  const host = $("editor");
  try {
    const cm = await import("./cm.js");
    const view = new cm.EditorView({
      parent: host,
      state: cm.EditorState.create({
        doc: ws.files[ws.current],
        extensions: [
          cm.basicSetup,
          cm.go(),
          cm.oneDark,
          cm.keymap.of([
            { key: "Mod-Enter", run: () => { run(); return true; } },
            cm.indentWithTab,
          ]),
          cm.EditorView.updateListener.of((u) => { if (u.docChanged) onEdit(); }),
          cm.EditorState.tabSize.of(4),
        ],
      }),
    });
    editor = {
      get: () => view.state.doc.toString(),
      set: (text) => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } }),
      goto: (line) => {
        const l = view.state.doc.line(Math.min(Math.max(line, 1), view.state.doc.lines));
        view.dispatch({ selection: { anchor: l.from, head: l.to }, scrollIntoView: true });
        view.focus();
      },
      focus: () => view.focus(),
    };
  } catch (err) {
    console.warn("CodeMirror failed to load, using a plain textarea", err);
    const ta = document.createElement("textarea");
    ta.className = "fallback";
    ta.spellcheck = false;
    ta.value = ws.files[ws.current];
    ta.addEventListener("input", onEdit);
    ta.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); }
      if (e.key === "Tab") { e.preventDefault(); ta.setRangeText("\t", ta.selectionStart, ta.selectionEnd, "end"); onEdit(); }
    });
    host.append(ta);
    editor = {
      get: () => ta.value,
      set: (t) => { ta.value = t; },
      goto: (line) => {
        const lines = ta.value.split("\n");
        const start = lines.slice(0, line - 1).join("\n").length + (line > 1 ? 1 : 0);
        ta.focus();
        ta.setSelectionRange(start, start + (lines[line - 1] ?? "").length);
      },
      focus: () => ta.focus(),
    };
  }
}

// ---------- workspace ----------
let saveTimer;
let loading = false;
function onEdit() {
  if (loading) return;
  ws.files[ws.current] = editor.get();
  $("saved").textContent = "Saving…";
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => { save(); $("saved").textContent = "Saved in this browser"; }, 400);
}

function open(name) {
  ws.current = name;
  loading = true;
  editor.set(ws.files[name]);
  loading = false;
  $("fileName").value = name;
  $("saved").textContent = "";
  save();
  renderFiles();
}

function uniqueName(base) {
  if (!ws.files[base]) return base;
  const stem = base.replace(/\.go$/, "");
  for (let i = 2; ; i++) if (!ws.files[`${stem}-${i}.go`]) return `${stem}-${i}.go`;
}

function renderFiles() {
  const ul = $("files");
  ul.replaceChildren(...Object.keys(ws.files).sort().map((name) => {
    const li = document.createElement("li");
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = name;
    if (name === ws.current) b.className = "active";
    b.onclick = () => open(name);
    li.append(b);
    return li;
  }));
  $("who").textContent = `Signed in as guest-${ws.user} · ${Object.keys(ws.files).length} program${Object.keys(ws.files).length === 1 ? "" : "s"}`;
}

function renderExamples() {
  const label = { runs: "runs", blocked: "blocked", limited: "limited" };
  $("examples").replaceChildren(...examples.map((ex) => {
    const li = document.createElement("li");
    const b = document.createElement("button");
    b.type = "button";
    b.title = ex.name;
    b.innerHTML = `<span class="t"></span><span class="badge ${ex.kind}">${label[ex.kind]}</span>`;
    b.querySelector(".t").textContent = ex.title;
    b.onclick = () => {
      const same = ws.files[ex.name];
      const name = same === undefined || same === ex.code ? ex.name : uniqueName(ex.name);
      ws.files[name] = ex.code;
      open(name);
      resetOutput();
    };
    li.append(b);
    return li;
  }));
}

$("newBtn").onclick = () => {
  const name = uniqueName("main.go");
  ws.files[name] = 'package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("hi")\n}\n';
  open(name);
  editor.focus();
};

$("deleteBtn").onclick = () => {
  if (Object.keys(ws.files).length === 1) {
    alert("Keep at least one program.");
    return;
  }
  if (!confirm(`Delete ${ws.current}?`)) return;
  delete ws.files[ws.current];
  open(Object.keys(ws.files).sort()[0]);
};

$("fileName").addEventListener("change", () => {
  let next = $("fileName").value.trim().replace(/[^\w.\-]/g, "_");
  if (!next) { $("fileName").value = ws.current; return; }
  if (!next.endsWith(".go")) next += ".go";
  if (next === ws.current) { $("fileName").value = next; return; }
  if (ws.files[next]) { alert(`${next} already exists.`); $("fileName").value = ws.current; return; }
  ws.files[next] = ws.files[ws.current];
  delete ws.files[ws.current];
  open(next);
});
$("fileName").addEventListener("keydown", (e) => { if (e.key === "Enter") e.target.blur(); });

// ---------- output ----------
const stageEls = Object.fromEntries([...$("stages").children].map((li) => [li.dataset.stage, li]));
function stage(name, state, text = "") {
  const li = stageEls[name];
  li.className = state;
  li.querySelector(".t").textContent = text;
}
function resetOutput() {
  for (const k of Object.keys(stageEls)) stage(k, "");
  $("console").innerHTML = '<p class="hint">Press <kbd>Run</kbd> or <kbd>Ctrl</kbd>+<kbd>Enter</kbd>. Try the blocked and limited examples to see the sandbox at work.</p>';
  $("status").replaceChildren();
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function ms(n) {
  return n >= 1000 ? `${(n / 1000).toFixed(2)} s` : `${n} ms`;
}

// Turns "main.go:5:27: undefined: x" into a clickable line link.
function withLineLinks(text) {
  const frag = document.createDocumentFragment();
  const re = /(?:\.[\\/])?main\.go:(\d+)(?::\d+)?/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    frag.append(text.slice(last, m.index));
    const a = el("button", "", m[0].replace(/^\.[\\/]/, ""));
    a.type = "button";
    a.style.cssText = "background:none;border:0;padding:0;color:var(--accent-2);cursor:pointer;font:inherit;text-decoration:underline";
    a.onclick = () => editor.goto(Number(m[1]));
    frag.append(a);
    last = m.index + m[0].length;
  }
  frag.append(text.slice(last));
  return frag;
}

function statusItem(label, value, cls = "") {
  const s = el("span", cls);
  s.append(`${label} `, el("b", "", value));
  $("status").append(s);
}

// ---------- run ----------
let running = false;
let tick;

async function post(path, code) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `Server error (${r.status})`);
  return body;
}

function showBlocked(check) {
  const box = el("div", "blocked");
  box.append(el("h3", "", "Rejected before it ran"));
  box.append(el("p", "sys", "The safety check found code that could reach outside the sandbox:"));
  const ul = el("ul");
  for (const f of check.findings) {
    const li = el("li");
    if (f.line) {
      const b = el("button", "", `line ${f.line}`);
      b.type = "button";
      b.onclick = () => editor.goto(f.line);
      li.append(b, " ");
    }
    li.append(el("code", "", f.rule), ` — ${f.detail}`);
    ul.append(li);
  }
  box.append(ul);
  $("console").replaceChildren(box);
}

function limitMessage(res) {
  const err = res.stderr || "";
  if (/out of memory|cannot allocate memory/i.test(err)) return ["Stopped: the program went over its memory limit.", "bad"];
  if (res.timedOut) return ["Stopped: the program went over its time limit.", "bad"];
  if (res.exitCode === 137 || res.exitCode === -1 || /signal: (killed|cpu time)/i.test(err)) return ["Stopped by the sandbox: CPU time limit reached.", "bad"];
  return null;
}

async function run() {
  if (running) return;
  running = true;
  const code = editor.get();
  ws.files[ws.current] = code;
  save();
  $("runBtn").disabled = true;
  $("status").replaceChildren();
  for (const k of Object.keys(stageEls)) stage(k, "");
  $("console").replaceChildren(el("p", "sys", "Checking your program…"));
  // On phones the output sits below the editor, so bring it into view.
  if (window.matchMedia("(max-width: 960px)").matches) $("stages").scrollIntoView({ behavior: "smooth", block: "start" });

  try {
    // 1. Safety check (fast, so the pipeline visibly moves).
    stage("check", "active");
    const t0 = performance.now();
    const check = await post("api/check", code);
    const checkMs = Math.max(1, Math.round(performance.now() - t0));
    if (!check.ok) {
      stage("check", "fail", "rejected");
      for (const k of ["queue", "build", "run"]) stage(k, "skip");
      showBlocked(check);
      statusItem("Imports:", check.imports.join(", ") || "none");
      return;
    }
    stage("check", "ok", `${check.imports.length} import${check.imports.length === 1 ? "" : "s"} ok`);

    // 2–4. Queue, build and run happen on the server in one request.
    stage("queue", "active");
    stage("build", "active");
    const started = performance.now();
    tick = setInterval(() => {
      stage("build", "active", ms(Math.round(performance.now() - started)));
    }, 100);
    $("console").replaceChildren(el("p", "sys", "Waiting for a worker, then building…"));
    const res = await post("api/run", code);
    clearInterval(tick);

    stage("queue", "ok", res.queuedMs >= 50 ? `${res.worker} · waited ${ms(res.queuedMs)}` : res.worker || "–");
    const out = el("div");
    if (res.error) {
      stage("build", "fail");
      stage("run", "skip");
      out.append(el("p", "stderr", res.error));
    } else if (res.stage === "build") {
      stage("build", "fail", res.timedOut ? "timed out" : "compile error");
      stage("run", "skip");
      out.append(el("p", "sys", "The program didn't compile:"));
      const pre = el("div", "stderr");
      pre.append(withLineLinks(res.stderr));
      out.append(pre);
    } else {
      stage("build", "ok", ms(res.buildMs));
      const limit = limitMessage(res);
      stage("run", res.exitCode === 0 && !limit ? "ok" : "fail", res.exitCode === 0 ? ms(res.runMs) : limit ? "stopped" : `exit ${res.exitCode}`);
      if (res.stdout) out.append(el("div", "", res.stdout));
      if (res.stderr) {
        // An out-of-memory crash prints a long runtime stack; its first line says it all.
        const text = /out of memory/i.test(res.stderr) ? res.stderr.split("\n")[0] : res.stderr;
        const pre = el("div", "stderr");
        pre.append(withLineLinks(text));
        out.append(pre);
      }
      if (!res.stdout && !res.stderr) out.append(el("p", "sys", "(no output)"));
      if (res.truncated) out.append(el("p", "sys", "Output was cut off at 64 KB."));
      if (limit) out.append(el("p", "stderr", limit[0]));
    }
    $("console").replaceChildren(out);

    statusItem("Worker:", res.worker || "–");
    statusItem("Exit code:", String(res.exitCode), res.exitCode === 0 ? "good" : "bad");
    statusItem("Check:", ms(checkMs));
    if (res.buildMs) statusItem("Build:", ms(res.buildMs));
    if (res.runMs) statusItem("Run:", ms(res.runMs));
    if (res.timedOut) statusItem("Limit:", "time", "warn");
  } catch (err) {
    clearInterval(tick);
    for (const k of Object.keys(stageEls)) if (stageEls[k].className === "active") stage(k, "fail");
    $("console").replaceChildren(el("p", "stderr", err.message || String(err)));
  } finally {
    running = false;
    $("runBtn").disabled = false;
  }
}

$("runBtn").onclick = run;

$("formatBtn").onclick = async () => {
  try {
    const res = await post("api/format", editor.get());
    if (res.error) {
      $("console").replaceChildren(el("p", "sys", "Can't format yet:"), withLineLinks(res.error.replace(/^(\d+):/, "main.go:$1:")));
      return;
    }
    editor.set(res.code);
    onEdit();
  } catch (err) {
    $("console").replaceChildren(el("p", "stderr", err.message));
  }
};

// ---------- how it works ----------
$("howBtn").onclick = async () => {
  $("how").showModal();
  if ($("limits").childElementCount) return;
  try {
    const info = await (await fetch("api/info")).json();
    const l = info.limits;
    const chips = [
      `${l.runSeconds} s wall time`, `${l.cpuSeconds} s CPU`, `${l.memoryMB} MB memory`,
      `${l.outputKB} KB output`, `${l.sourceKB} KB source`, `${l.runsPerMinute} runs/min per IP`,
      `${info.workers} workers`, `${info.allowedImports.length} allowed packages`,
    ];
    $("limits").replaceChildren(...chips.map((c) => el("span", "", c)));
    $("limits").title = "Allowed packages: " + info.allowedImports.join(", ");
  } catch { /* the dialog still makes sense without the numbers */ }
};

// ---------- start ----------
await setupEditor();
$("fileName").value = ws.current;
renderFiles();
renderExamples();
