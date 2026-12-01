export const lifecycleMarkup = `
  <section class="panel" aria-labelledby="lifecycle-title">
    <h3 id="lifecycle-title">Credential lifecycle</h3>
    <form id="rotate" autocomplete="off">
      <label for="replacement">Replacement token</label>
      <div class="form-row">
        <input id="replacement" type="password" required maxlength="4096" autocomplete="new-password" spellcheck="false" disabled>
        <button id="rotate-button" type="submit" disabled>Validate and rotate</button>
      </div>
    </form>
    <div class="disable-row">
      <p class="muted">Disabling stops new uses of this credential.</p>
      <button id="disable-item" class="danger" type="button" disabled>Disable credential</button>
    </div>
  </section>`;

export const lifecycleClient = `
function renderLifecycle(item) {
  const canRotate = item?.status === "active" && !!item.active_version_id;
  control("replacement").disabled = !canRotate;
  control("rotate-button").disabled = !canRotate;
  control("disable-item").disabled = !item || item.status === "disabled";
}

control("rotate").addEventListener("submit", event => {
  event.preventDefault();
  const item = selected;
  const secret = takeSecret("replacement");
  if (!item?.active_version_id || !secret) return;
  run(async () => {
    const updated = await request(itemPath(), {
      suffix: "/rotations",
      body: { expected_version_id: item.active_version_id, secret },
    });
    selectItem(updated);
    return refreshAfterMutation(refreshSelection, "Replacement activated.");
  });
});

control("disable-item").addEventListener("click", () => {
  if (busy || !selected || !window.confirm("Disable this credential and block new uses?")) return;
  run(async () => {
    selectItem(await request(itemPath(), { suffix: "/disable" }));
    return refreshAfterMutation(refreshSelection, "Credential disabled.");
  });
});

function grantAction(grant, itemId) {
  if (grant.status !== "active") return "";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "danger compact";
  button.textContent = "Revoke";
  button.setAttribute("aria-label", "Revoke grant " + grant.grant_id);
  button.addEventListener("click", () => {
    if (busy || selected?.item_id !== itemId || !window.confirm("Revoke this grant and block new uses?")) return;
    run(async () => {
      await request(itemPath(), { suffix: "/grants/" + encodeURIComponent(grant.grant_id) + "/revoke" });
      return refreshAfterMutation(loadDetails, "Grant revoked.");
    });
  });
  return button;
}
`;
