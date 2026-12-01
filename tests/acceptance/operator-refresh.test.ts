import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { pilot } from "../fixtures/pilot.ts";

class VaultElement {
  children: VaultElement[] = [];
  dataset: Record<string, string> = {};
  textContent = "";
  checked = false;
  disabled = false;
  hidden = false;
  value = "";
  readonly listeners = new Map<string, () => unknown>();

  readonly tag: string;

  constructor(tag = "") { this.tag = tag; }

  addEventListener(event: string, listener: () => unknown) { this.listeners.set(event, listener); }
  setAttribute() {}
  removeAttribute() {}
  toggleAttribute() {}
  append(...children: VaultElement[]) { this.children.push(...children); }
  replaceChildren() { this.children = []; }

  querySelectorAll(tag: string): VaultElement[] {
    return this.children.flatMap(child => [
      ...(child.tag === tag ? [child] : []), ...child.querySelectorAll(tag),
    ]);
  }

  async click() {
    const listener = this.listeners.get("click");
    assert.ok(listener, "Expected a click handler");
    await listener();
  }
}

test("refresh reloads a credential selected beyond the first 50 results", { timeout: 15000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  const itemsPath = "/v1/operator/items";
  for (let index = 0; index < 51; index++) {
    const enrolled = await h.operator(itemsPath, "POST", { label: "Synthetic credential " + index, secret: h.secret });
    assert.equal(enrolled.status, 201);
  }

  const elements = new Map<string, VaultElement>();
  function element(id: string) {
    const current = elements.get(id);
    if (current) return current;
    const created = new VaultElement();
    elements.set(id, created);
    return created;
  }
  const client = await h.send("/assets/operator.js");
  assert.equal(client.status, 200);
  await runInNewContext(client.text, {
    document: {
      getElementById: element,
      querySelector: () => ({ content: h.session.csrfToken }),
      createElement: (tag: string) => new VaultElement(tag),
    },
    window: new VaultElement(),
    HTMLElement: VaultElement,
    URLSearchParams,
    async fetch(path: string) {
      const result = await h.operator(path);
      return { ok: result.status === 200, json: async () => result.json() };
    },
  });

  const list = element("item-list");
  assert.equal(list.children.length, 50);
  await element("items-more").click();
  assert.equal(list.children.length, 51);
  const credential = list.children.at(-1)?.querySelectorAll("button")[0];
  assert.ok(credential);
  await credential.click();

  function metadata(label: string) {
    return element("item-meta").children.find(group => group.children[0]?.textContent === label)?.children[1]?.textContent;
  }
  const itemId = metadata("Credential ID");
  const initialVersion = metadata("Active version");
  assert.ok(itemId && initialVersion && initialVersion !== "—");

  const nonce = randomUUID();
  const secondSession = await h.app.openOperatorSession(await h.identities.signOperator({ nonce }), nonce);
  const sessionHeaders = { Cookie: secondSession.cookie, "X-CSRF-Token": secondSession.csrfToken };
  const itemPath = itemsPath + "/" + itemId;
  const rotated = await h.operator(itemPath + "/rotations", "POST", {
    expected_version_id: initialVersion, secret: h.replacement,
  }, sessionHeaders);
  assert.equal(rotated.status, 200);
  const currentVersion = rotated.json().active_version_id;
  assert.equal(typeof currentVersion, "string");
  assert.notEqual(currentVersion, initialVersion);

  await element("refresh").click();
  assert.equal(list.children.length, 50);
  assert.equal(metadata("Credential ID"), itemId);
  assert.equal(metadata("Active version"), currentVersion, "Refresh must display the current version of the page-two credential");
  assert.equal(element("notice").textContent, "Vault refreshed.");

  assert.equal((await h.send("/operator/items/" + itemId)).status, 401);
  assert.equal((await h.operator("/operator/items/not-enrolled")).status, 403);
  const disabled = await h.operator(itemPath + "/disable", "POST", undefined, sessionHeaders);
  assert.equal(disabled.status, 200);
  await element("refresh").click();
  assert.equal(metadata("State"), "disabled");
  assert.equal(element("rotate-button").disabled, true);
});
