import type { IncomingMessage, ServerResponse } from "node:http";
import { baseHeaders } from "../api/http.ts";
import { lifecycleClient, lifecycleMarkup } from "./lifecycle.ts";

function escapeAttribute(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function operatorPage(csrfToken: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="${escapeAttribute(csrfToken)}">
  <title>Operator vault | openPass</title>
  <link rel="stylesheet" href="/assets/operator.css">
  <script src="/assets/operator.js" defer></script>
</head>
<body>
  <header class="top"><div class="frame"><span class="brand">openPass</span></div></header>
  <main class="frame">
    <div class="title-row">
      <h1>Operator vault</h1>
      <button id="refresh" type="button">Refresh</button>
    </div>
    <p id="notice" class="notice" role="status" aria-live="polite"></p>
    <noscript>JavaScript is required to operate the vault.</noscript>
    <div id="vault">
      <div class="split">
        <section class="panel" aria-labelledby="items-title">
          <h2 id="items-title">Credentials</h2>
          <form id="search">
            <label for="query">Search by label</label>
            <div class="form-row">
              <input id="query" type="search" maxlength="128">
              <button type="submit">Search</button>
            </div>
          </form>
          <ul class="item-list" id="item-list" aria-label="Search results"></ul>
          <button id="items-more" type="button" hidden>Load more credentials</button>
        </section>
        <section class="panel" aria-labelledby="enroll-title">
          <h2 id="enroll-title">Enroll a credential</h2>
          <form id="enroll" autocomplete="off">
            <label for="label">Label</label>
            <input id="label" required maxlength="128">
            <label for="secret">API token</label>
            <input id="secret" type="password" required maxlength="4096" autocomplete="new-password" spellcheck="false">
            <button class="primary" type="submit">Enroll credential</button>
          </form>
        </section>
      </div>

      <section id="selected" class="selection" aria-labelledby="selected-title" hidden>
        <h2 id="selected-title">Credential details</h2>
        <dl id="item-meta" class="metadata"></dl>
        <div class="split">
          <section class="panel" aria-labelledby="grant-title">
            <h3 id="grant-title">Grant assignments</h3>
            <form id="assign">
              <label for="issuer-reference">Issuer grant reference</label>
              <div class="form-row">
                <input id="issuer-reference" required maxlength="128" spellcheck="false" autocomplete="off">
                <button id="assign-button" type="submit">Assign grant</button>
              </div>
            </form>
            <div class="table-scroll">
              <table id="grants-table">
                <thead><tr>
                  <th scope="col">Grant</th><th scope="col">Holder</th><th scope="col">Composition</th>
                  <th scope="col">Operation</th><th scope="col">State</th><th scope="col">Expires</th>
                  <th scope="col">Action</th>
                </tr></thead>
                <tbody id="grants-list"></tbody>
              </table>
            </div>
            <p id="grants-empty" class="muted" hidden>No grant assignments.</p>
            <button id="grants-more" type="button" hidden>Load more grants</button>
          </section>
          ${lifecycleMarkup}
        </div>
      </section>

      <section class="panel audit" aria-labelledby="audit-title">
        <div class="title-row">
          <h2 id="audit-title">Audit history</h2>
          <label class="filter" for="audit-selected">
            <input id="audit-selected" type="checkbox" disabled> Selected credential only
          </label>
        </div>
        <div class="table-scroll">
          <table id="audit-table">
            <thead><tr>
              <th scope="col">Time</th><th scope="col">Action</th><th scope="col">Outcome</th>
              <th scope="col">Actor</th><th scope="col">Credential</th><th scope="col">Grant</th>
              <th scope="col">Request</th>
            </tr></thead>
            <tbody id="audit-list"></tbody>
          </table>
        </div>
        <p id="audit-empty" class="muted" hidden>No audit events.</p>
        <button id="audit-more" type="button" hidden>Load more events</button>
      </section>
    </div>
  </main>
</body>
</html>`;
}

const operatorCss = `
  :root {
    color-scheme: light;
    font-family: system-ui, sans-serif;
    color: #172a2a;
    background: #f1f5f3;
    line-height: 1.5;
  }
  *, *::before, *::after { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body { margin: 0; }
  .frame { width: min(100% - 2rem, 77rem); margin-inline: auto; }
  .top { background: #153a35; color: #fff; padding: .8rem 0; }
  .brand { font-size: 1.12rem; font-weight: 750; letter-spacing: -.025em; }
  main { padding-block: 2rem 3rem; }
  h1, h2, h3 { margin: 0 0 .8rem; line-height: 1.2; letter-spacing: -.025em; }
  h1 { font-size: clamp(1.7rem, 3vw, 2.5rem); }
  h2 { font-size: 1.25rem; }
  h3 { font-size: 1.1rem; }
  .title-row { display: flex; gap: 1rem; align-items: baseline; justify-content: space-between; flex-wrap: wrap; }
  .notice { min-height: 1.5rem; margin: .3rem 0 1rem; color: #21584b; overflow-wrap: anywhere; }
  .notice[data-error] { color: #842e29; }
  .split { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 1rem; }
  .panel { min-width: 0; padding: 1.2rem; border: 1px solid #cedbd7; border-radius: .8rem; background: #fff; }
  .selection, .audit { margin-top: 1.3rem; }
  .metadata {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr));
    gap: .65rem; margin: 0 0 1rem; padding: .9rem 1rem;
    border: 1px solid #cedbd7; border-radius: .6rem; background: #e5eeea;
  }
  dt { color: #3e5350; font-size: .82rem; font-weight: 650; }
  dd { margin: .2rem 0 0; overflow-wrap: anywhere; }
  form { display: grid; gap: .35rem; }
  #enroll button { margin-top: .55rem; justify-self: start; }
  label { font-size: .85rem; font-weight: 650; }
  .form-row { display: flex; gap: .45rem; flex-wrap: wrap; align-items: stretch; }
  .form-row input { flex: 1 1 9rem; }
  input:not([type="checkbox"]), button {
    font: inherit; min-height: 2.65rem; padding: .42rem .7rem;
    border: 1px solid #829a93; border-radius: .4rem; background: #fff; color: #172a2a;
  }
  input:not([type="checkbox"]) { min-width: 0; width: 100%; }
  button { cursor: pointer; font-weight: 650; }
  button:hover:not(:disabled) { background: #e9f1ee; }
  button:disabled { cursor: default; opacity: .65; }
  button.primary { background: #21584b; border-color: #21584b; color: #fff; }
  button.primary:hover:not(:disabled) { background: #17473c; }
  button.danger { color: #842e29; border-color: #a77571; }
  button.compact { padding-inline: .5rem; min-height: 2.15rem; }
  :focus-visible { outline: 3px solid #186b8d; outline-offset: 2px; }
  .item-list { list-style: none; padding: 0; margin: .7rem 0; }
  .item-list button {
    width: 100%; display: flex; justify-content: space-between; gap: 1rem;
    text-align: left; border-color: transparent; overflow-wrap: anywhere;
  }
  .item-list button[aria-pressed="true"] { background: #e5eeea; border-color: #829a93; }
  .muted { color: #425753; }
  .item-list small { color: #425753; font-weight: 500; text-transform: capitalize; }
  .disable-row { margin-top: 1.15rem; border-top: 1px solid #cedbd7; }
  .filter { display: flex; align-items: center; gap: .35rem; }
  .table-scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: .85rem; margin-top: .6rem; }
  th, td { padding: .55rem .45rem; text-align: left; vertical-align: top; border-bottom: 1px solid #d8e2df; }
  td { min-width: 5rem; overflow-wrap: anywhere; }
  [id$="-more"] { margin-top: .6rem; }
  @media (max-width: 54rem) { .split { grid-template-columns: minmax(0, 1fr); } }
`;

const operatorClient = `
"use strict";
const control = id => document.getElementById(id);
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const itemsPath = "/v1/operator/items";
const auditPath = "/v1/operator/audit";
let selected = null;
let query = "";
let busy = false;
const cursors = { items: null, grants: null, audit: null };

const errors = {
  invalid_request: "Check the fields and try again.",
  unauthenticated: "Your operator session has expired. Sign in again to continue.",
  access_refused: "The vault refused this action.",
  conflict: "The vault state changed or the action already completed. Refresh and try again.",
  upstream_failure: "The status service could not validate the credential.",
  dependency_unavailable: "A vault dependency is unavailable. Try again shortly.",
};

function notice(text, isError = false) {
  const banner = control("notice");
  banner.textContent = text;
  banner.toggleAttribute("data-error", isError);
}

async function request(path, mutation) {
  const options = { credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store" };
  if (mutation) {
    options.method = "POST";
    options.headers = { "X-CSRF-Token": csrf };
    if (mutation.body) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(mutation.body);
    }
  }
  const response = await fetch(path + (mutation?.suffix ?? ""), options);
  if (response.ok) return response.json();
  const failure = await response.json().catch(() => null) ?? {};
  const message = Object.hasOwn(errors, failure.code) ? errors[failure.code] : "The vault request failed.";
  const reference = typeof failure.request_id === "string" &&
    /^[0-9a-f-]{36}$/i.test(failure.request_id) ? " Request " + failure.request_id + "." : "";
  throw { publicMessage: message + reference };
}

async function run(action, success = "") {
  if (busy) return;
  busy = true;
  control("vault").setAttribute("aria-busy", "true");
  notice("Working…");
  try {
    const message = await action();
    if (message !== false) notice(success);
  } catch (error) {
    notice(error?.publicMessage ?? "The vault request failed.", true);
  } finally {
    control("vault").removeAttribute("aria-busy");
    busy = false;
  }
}

async function refreshAfterMutation(refresh, message) {
  try {
    await refresh();
    notice(message);
  } catch {
    notice(message + " Refresh the vault to update the view.", true);
  }
  return false;
}

function takeSecret(id) {
  const input = control(id);
  const value = input.value;
  input.value = "";
  return value;
}

function itemPath(base = itemsPath) {
  return base + "/" + encodeURIComponent(selected.item_id);
}

function formatDate(value) {
  const instant = value && new Date(value);
  return instant && Number.isFinite(instant.getTime()) ? instant.toLocaleString() : "—";
}

function renderSelection() {
  control("selected").hidden = !selected;
  control("audit-selected").disabled = !selected;
  if (!selected) control("audit-selected").checked = false;
  renderLifecycle(selected);
  if (selected) {
    control("selected-title").textContent = selected.label;
    control("issuer-reference").disabled = selected.status !== "active";
    control("assign-button").disabled = selected.status !== "active";
    control("item-meta").replaceChildren();
    for (const [label, value] of [
      ["State", selected.status],
      ["Credential ID", selected.item_id],
      ["Active version", selected.active_version_id ?? "—"],
      ["Last used", formatDate(selected.last_used_at)],
    ]) {
      const group = document.createElement("div");
      const term = document.createElement("dt");
      const description = document.createElement("dd");
      term.textContent = label;
      description.textContent = value;
      group.append(term, description);
      control("item-meta").append(group);
    }
  }
  for (const button of control("item-list").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.itemId === selected?.item_id));
  }
}

async function page(kind, path, parameters, append) {
  const search = new URLSearchParams(parameters);
  if (append && cursors[kind]) search.set("cursor", cursors[kind]);
  const suffix = search.size ? "?" + search.toString() : "";
  const records = await request(path + suffix);
  cursors[kind] = records.next_cursor;
  control(kind + "-more").hidden = !cursors[kind];
  return records.items;
}

function itemButton(item) {
  const row = document.createElement("li");
  const button = document.createElement("button");
  const label = document.createElement("span");
  const state = document.createElement("small");
  button.type = "button";
  button.dataset.itemId = item.item_id;
  label.textContent = item.label;
  state.textContent = item.status;
  button.append(label, state);
  row.append(button);
  button.addEventListener("click", () => run(async () => {
    selectItem(item);
    await loadDetails();
  }));
  return row;
}

async function loadItems(append = false) {
  const items = await page("items", itemsPath, query ? { query } : {}, append);
  const list = control("item-list");
  if (!append) list.replaceChildren();
  list.append(...items.map(itemButton));
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "muted";
    empty.textContent = query ? "No credentials match this search." : "No credentials enrolled.";
    list.append(empty);
  }
  selected = items.find(item => item.item_id === selected?.item_id) ?? selected;
  renderSelection();
}

function tableRow(values) {
  const row = document.createElement("tr");
  for (const value of values) {
    const cell = document.createElement("td");
    if (value instanceof HTMLElement) cell.append(value);
    else cell.textContent = value ?? "—";
    row.append(cell);
  }
  return row;
}

function renderTable(kind, rows, append) {
  const list = control(kind + "-list");
  if (!append) list.replaceChildren();
  list.append(...rows);
  control(kind + "-table").hidden = !list.children.length;
  control(kind + "-empty").hidden = !!list.children.length;
}

async function loadGrants(append = false) {
  if (!selected) return;
  const itemId = selected.item_id;
  const grants = await page("grants", itemPath() + "/grants", {}, append);
  renderTable("grants", grants.map(grant => tableRow([
    grant.grant_id, grant.holder_id, grant.composition_id, grant.operation, grant.status,
    formatDate(grant.expires_at), grantAction(grant, itemId),
  ])), append);
}

async function loadAudit(append = false) {
  const parameters = selected && control("audit-selected").checked ? { item_id: selected.item_id } : {};
  const events = await page("audit", auditPath, parameters, append);
  renderTable("audit", events.map(event => tableRow([
    formatDate(event.occurred_at), event.action, event.outcome, event.actor_id,
    event.item_id, event.grant_id, event.request_id,
  ])), append);
}

async function loadDetails() {
  const results = await Promise.allSettled([loadGrants(), loadAudit()]);
  const failure = results.find(result => result.status === "rejected");
  if (failure) throw failure.reason;
}

function clearList(kind) {
  control(kind + "-list").replaceChildren();
  control(kind + "-table").hidden = true;
  control(kind + "-empty").hidden = true;
  control(kind + "-more").hidden = true;
  cursors[kind] = null;
}

function selectItem(item) {
  if (selected?.item_id !== item.item_id) {
    takeSecret("replacement");
    control("issuer-reference").value = "";
    clearList("grants");
    if (control("audit-selected").checked) clearList("audit");
  }
  selected = item;
  renderSelection();
}

async function refreshSelection() {
  await loadItems();
  if (selected) selectItem(await request(itemPath("/operator/items")));
  await loadDetails();
}

${lifecycleClient}

control("search").addEventListener("submit", event => {
  event.preventDefault();
  run(async () => {
    query = control("query").value.trim();
    await loadItems();
  });
});
control("refresh").addEventListener("click", () => run(refreshSelection, "Vault refreshed."));
control("items-more").addEventListener("click", () => run(() => loadItems(true)));
control("grants-more").addEventListener("click", () => run(() => loadGrants(true)));
control("audit-more").addEventListener("click", () => run(() => loadAudit(true)));
control("audit-selected").addEventListener("change", event => {
  if (busy) {
    event.target.checked = !event.target.checked;
    return;
  }
  run(async () => {
    clearList("audit");
    await loadAudit();
  });
});
control("enroll").addEventListener("submit", event => {
  event.preventDefault();
  const secret = takeSecret("secret");
  if (!secret) return;
  run(async () => {
    selectItem(await request(itemsPath, { body: { label: control("label").value.trim(), secret } }));
    control("label").value = "";
    query = "";
    control("query").value = "";
    return refreshAfterMutation(refreshSelection, "Credential enrolled.");
  });
});
control("assign").addEventListener("submit", event => {
  event.preventDefault();
  if (!selected) return;
  run(async () => {
    const reference = control("issuer-reference");
    await request(itemPath(), { suffix: "/grants", body: { issuer_grant_reference: reference.value.trim() } });
    reference.value = "";
    return refreshAfterMutation(loadDetails, "Grant assigned.");
  });
});
window.addEventListener("pagehide", () => {
  takeSecret("secret");
  takeSecret("replacement");
});
run(refreshSelection);
`;

export function serveOperatorPage(
  request: IncomingMessage,
  response: ServerResponse,
  csrfToken: string,
): boolean {
  if (request.method !== "GET") return false;
  let body: string;
  let type: string;
  switch (request.url) {
    case "/":
      type = "text/html";
      body = operatorPage(csrfToken);
      break;
    case "/assets/operator.js":
      type = "text/javascript";
      body = operatorClient;
      break;
    case "/assets/operator.css":
      type = "text/css";
      body = operatorCss;
      break;
    default:
      return false;
  }
  baseHeaders(response);
  response.writeHead(200, { "Content-Type": `${type}; charset=utf-8` });
  response.end(body);
  return true;
}
