// Show that a scan is running and stop a second click. The site works without this file.
const form = document.getElementById("scan");
if (form) {
  const button = form.querySelector("button"), busy = document.getElementById("busy");
  const set = on => { button.disabled = on; button.textContent = on ? "Scanning" : "Scan code"; busy.textContent = on ? "Checking each function. This takes a few seconds." : ""; };
  form.addEventListener("submit", () => set(true));
  addEventListener("pageshow", () => set(false)); // also when the user presses Back
}

// Passkeys. The browser asks for the fingerprint, face or PIN and signs a one-time challenge from the server. The private key never leaves the device.
const post = async (url, body) => {
  const reply = await fetch(url, { method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-CSRFToken": document.querySelector("meta[name=csrf-token]").content } });
  const data = await reply.json();
  if (reply.status === 401) location.assign(data.next);
  if (!reply.ok) throw new Error(data.error);
  return data;
};
for (const f of document.querySelectorAll("form.passkey")) {
  const button = f.querySelector("button"), status = f.querySelector(".status");
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) continue; // the page already says why the button is off
  const adding = f.dataset.finish.endsWith("/new");
  button.disabled = false;
  status.textContent = "";
  f.addEventListener("submit", async event => {
    event.preventDefault();
    button.disabled = true;
    status.textContent = "";
    try {
      const options = await post(f.dataset.start, { name: f.elements.name?.value });
      const key = adding ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
      location.assign((await post(f.dataset.finish, key.toJSON())).next);
    } catch (e) {
      status.textContent = e.name === "InvalidStateError" ? "This device already has a passkey for your account."
        : e.name === "NotAllowedError" ? "The passkey request was cancelled or timed out. Try again."
        : e.name === "Error" ? e.message : "The passkey did not work. Check your connection and try again.";
      button.disabled = false;
    }
  });
}
