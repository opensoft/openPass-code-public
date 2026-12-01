import { createKey, unlockKey, sealLogin, openSummary, openPassword } from "./crypto.mjs";

const byId = id => document.getElementById(id);
const status = message => { byId("status").textContent = message; };
let csrf;
let vault;
let key;
let entries = [];
let selected;
let editing;
let epoch = 0;
let busy = false;
let expirationTimer;

class RequestError extends Error {
  constructor(statusCode) {
    super("Vault request failed");
    this.statusCode = statusCode;
  }
}

async function api(path, { method = "GET", payload } = {}) {
  const headers = {};
  if (method !== "GET") headers["x-csrf-token"] = csrf;
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { method, headers, cache: "no-store", signal: AbortSignal.timeout(15000),
    body: payload === undefined ? undefined : JSON.stringify(payload) });
  if (!response.ok) throw new RequestError(response.status);
  return response.json();
}

function hidePassword() {
  byId("password").textContent = "";
  byId("password").hidden = true;
  byId("show").textContent = "Show password";
  byId("show").setAttribute("aria-expanded", "false");
}

function concealDetail() {
  hidePassword();
  for (const id of ["item-title", "item-status", "item-username", "item-website"]) byId(id).textContent = "";
  byId("history").replaceChildren();
  byId("history").hidden = true;
  byId("detail").hidden = true;
}

function lock() {
  epoch++;
  key = undefined;
  entries = [];
  selected = undefined;
  editing = undefined;
  byId("items").replaceChildren();
  byId("item-form").reset();
  byId("item-form").hidden = true;
  byId("unlock-form").reset();
  byId("search").value = "";
  concealDetail();
  byId("unlocked").hidden = true;
  byId("lock").hidden = true;
  byId("locked").hidden = !csrf;
  byId("session-actions").hidden = !csrf;
  byId("sign-in").hidden = Boolean(csrf);
}

function signedOut() {
  clearTimeout(expirationTimer);
  csrf = undefined;
  vault = undefined;
  lock();
}

function configureUnlock() {
  byId("unlock-heading").textContent = vault ? "Unlock your vault" : "Create your personal vault";
  byId("unlock-help").textContent = vault
    ? "Enter the vault passphrase you set when you created this vault."
    : "Choose a long, unique passphrase of at least 16 characters. Save it somewhere safe. This version cannot recover a forgotten passphrase.";
  byId("unlock").textContent = vault ? "Unlock" : "Create vault";
  byId("confirmation-label").hidden = Boolean(vault);
}

function run(operation, failure) {
  return async event => {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    const started = epoch;
    const active = () => epoch === started;
    status("");
    try {
      await operation(active);
    } catch (error) {
      if (!active()) return;
      if (error instanceof RequestError && error.statusCode === 401) {
        signedOut();
        status("Your session ended. Sign in again to unlock your vault.");
      } else if (error instanceof RequestError && error.statusCode === 409) {
        status("The record changed or reached its storage limit. Any unsaved changes are still in the form. Lock and unlock to refresh.");
      } else {
        status(failure);
      }
    } finally {
      busy = false;
    }
  };
}

const itemPath = id => "/v1/vault/" + vault.id + "/items" + (id ? "/" + id : "");

function renderList() {
  const query = byId("search").value.trim().toLowerCase();
  const buttons = [];
  for (const entry of entries) {
    const title = entry.summary?.title ?? "Deleted login";
    if (![title, entry.summary?.username, entry.summary?.website]
      .some(field => field?.toLowerCase().includes(query))) continue;
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = title;
    if (selected?.id === entry.id) button.setAttribute("aria-current", "true");
    button.onclick = () => { if (!busy) select(entry); };
    li.append(button);
    buttons.push(li);
  }
  byId("items").replaceChildren(...buttons);
}

async function reload(active) {
  const list = await api(itemPath());
  if (!active()) return;
  const snapshots = await Promise.all(list.map(async row => ({ ...row, summary: row.envelope
    ? await openSummary(key, vault.id, row.id, row) : null })));
  if (!active()) return;
  entries = snapshots;
  renderList();
}

function select(entry) {
  hidePassword();
  byId("history").replaceChildren();
  byId("history").hidden = true;
  byId("item-form").reset();
  byId("item-form").hidden = true;
  editing = undefined;
  selected = entry;
  byId("detail").hidden = false;
  byId("item-title").textContent = entry.summary?.title ?? "Deleted login";
  byId("item-status").textContent = entry.summary ? "" : "In trash. Choose a version to restore.";
  byId("item-username").textContent = entry.summary?.username ?? "";
  byId("item-website").textContent = entry.summary?.website ?? "";
  for (const id of ["metadata", "edit", "remove"]) byId(id).hidden = !entry.summary;
  renderList();
}

function edit(entry) {
  concealDetail();
  editing = entry;
  byId("item-form").reset();
  byId("editor-title").textContent = entry ? "Edit login" : "New login";
  byId("title").value = entry?.summary?.title ?? "";
  byId("username").value = entry?.summary?.username ?? "";
  byId("website").value = entry?.summary?.website ?? "";
  byId("new-password").required = !entry;
  byId("new-password").placeholder = entry ? "Leave blank to keep current password" : "";
  byId("item-form").hidden = false;
  byId("title").focus();
}

async function write(active, id, expectedVersion, login) {
  const envelope = login && await sealLogin(key, vault.id, id, expectedVersion + 1, login);
  if (!active()) return;
  await api(itemPath(id), { method: "PUT", payload: { expectedVersion, envelope } });
  if (!active()) return;
  await reload(active);
  if (active()) {
    const entry = entries.find(candidate => candidate.id === id);
    if (entry) select(entry);
    status("Vault updated.");
  }
}

byId("lock").onclick = () => {
  lock();
  status("Vault locked.");
  byId("passphrase").focus();
};
byId("sign-out").onclick = async () => {
  const request = api("/v1/sign-out", { method: "POST" });
  signedOut();
  try {
    await request;
    status("Signed out of openPass.");
  } catch {
    status("The vault is locked. The server did not confirm sign-out.");
  }
};
window.addEventListener("pagehide", lock);
byId("search").oninput = renderList;
byId("add").onclick = () => { if (!busy) edit(); };
byId("edit").onclick = () => { if (!busy && selected?.envelope) edit(selected); };
byId("cancel").onclick = () => {
  if (busy) return;
  byId("item-form").reset();
  byId("item-form").hidden = true;
  editing = undefined;
  if (selected) select(selected);
};
byId("unlock-form").onsubmit = run(async active => {
  const passphrase = byId("passphrase").value;
  const confirmation = byId("confirmation").value;
  byId("unlock-form").reset();
  vault = await api("/v1/vault");
  if (!active()) return;
  configureUnlock();
  let unlocked;
  if (vault) {
    unlocked = await unlockKey(vault.id, vault.key, passphrase);
  } else {
    if (passphrase.length < 16 || passphrase !== confirmation) {
      status("Use matching passphrases of at least 16 characters.");
      return;
    }
    const id = crypto.randomUUID();
    const { key: created, ...wrapped } = await createKey(id, passphrase);
    if (!active()) return;
    await api("/v1/vault", { method: "PUT", payload: { id, ...wrapped } });
    if (!active()) return;
    vault = { id, key: wrapped };
    configureUnlock();
    unlocked = created;
  }
  if (!active()) return;
  key = unlocked;
  try {
    await reload(active);
  } catch (error) {
    key = undefined;
    throw error;
  }
  if (!active()) return;
  byId("locked").hidden = true;
  byId("unlocked").hidden = false;
  byId("lock").hidden = false;
  byId("search").focus();
}, "Could not unlock the vault. Check your vault passphrase and try again.");

byId("item-form").onsubmit = run(async active => {
  const login = {
    title: byId("title").value.trim(), username: byId("username").value.trim(),
    website: byId("website").value.trim(), password: byId("new-password").value,
  };
  if (!login.title || (!login.password && !editing)) {
    status("Enter a title and password.");
    return;
  }
  const id = editing?.id ?? crypto.randomUUID();
  const version = editing?.version ?? 0;
  if (!login.password) login.password = await openPassword(key, vault.id, id, editing);
  if (active()) await write(active, id, version, login);
}, "Could not save this login.");

byId("show").onclick = run(async active => {
  if (!byId("password").hidden) return hidePassword();
  if (!selected?.envelope) return;
  const password = await openPassword(key, vault.id, selected.id, selected);
  if (!active()) return;
  byId("password").textContent = password;
  byId("password").hidden = false;
  byId("show").textContent = "Hide password";
  byId("show").setAttribute("aria-expanded", "true");
}, "Could not reveal the password.");

byId("remove").onclick = run(async active => {
  if (selected?.envelope && window.confirm("Move this login to trash?")) {
    await write(active, selected.id, selected.version, null);
  }
}, "Could not move this login to trash.");

byId("history-button").onclick = run(async active => {
  if (!selected) return;
  const item = selected;
  const revisions = await api(itemPath(item.id));
  if (!active()) return;
  const list = [];
  for (const revision of revisions) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = "Version " + revision.version +
      (revision.envelope ? "" : " · deleted") + (revision.version === item.version ? " · current" : "");
    li.append(label);
    if (revision.envelope && revision.version !== item.version) {
      const restore = document.createElement("button");
      restore.type = "button";
      restore.textContent = "Restore version " + revision.version;
      restore.onclick = run(async visible => {
        const summary = await openSummary(key, vault.id, item.id, revision);
        if (!visible()) return;
        const password = await openPassword(key, vault.id, item.id, revision);
        if (visible()) await write(visible, item.id, item.version, { ...summary, password });
      }, "Could not restore this version.");
      li.append(restore);
    }
    list.push(li);
  }
  byId("history").replaceChildren(...list);
  byId("history").hidden = false;
}, "Could not load version history.");

try {
  const session = await api("/v1/session");
  csrf = session.csrf;
  vault = await api("/v1/vault");
  configureUnlock();
  lock();
  expirationTimer = setTimeout(() => {
    signedOut();
    status("Your session ended. Sign in again to unlock your vault.");
  }, Math.max(0, session.expires - Date.now()));
} catch (error) {
  signedOut();
  if (!(error instanceof RequestError && error.statusCode === 401)) status("Could not open the vault.");
}
