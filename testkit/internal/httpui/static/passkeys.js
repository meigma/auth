import { create, get, supported } from "/static/webauthn-json-2.1.1.js";

const loginButton = document.querySelector("[data-passkey-login]");
const registerButton = document.querySelector("[data-passkey-register]");

if (loginButton) {
  loginButton.addEventListener("click", async () => {
    const panel = loginButton.closest("[data-passkey-login-panel]");
    await runPasskeyLogin(panel, loginButton);
  });
}

if (registerButton) {
  registerButton.addEventListener("click", async () => {
    const panel = registerButton.closest("[data-passkey-registration-panel]");
    await runPasskeyRegistration(panel, registerButton);
  });
}

async function runPasskeyRegistration(panel, button) {
  await withBusy(panel, button, "Waiting for authenticator...", async () => {
    const begin = await postJSON(panel, "/auth/passkey/register/begin", {});
    const credential = await create(begin.options);
    const finish = await postJSON(panel, "/auth/passkey/register/finish", {
      ceremony_id: begin.ceremony_id,
      response: credential,
    });
    if (finish.registered) {
      setStatus(panel, "Passkey registered.");
    }
  });
}

async function runPasskeyLogin(panel, button) {
  await withBusy(panel, button, "Waiting for authenticator...", async () => {
    const begin = await postJSON(panel, "/auth/passkey/login/begin", {});
    const credential = await get(begin.options);
    const finish = await postJSON(panel, "/auth/passkey/login/finish", {
      ceremony_id: begin.ceremony_id,
      response: credential,
    });
    window.location.assign(sameOriginPath(finish.redirect));
  });
}

async function withBusy(panel, button, message, fn) {
  if (!supported()) {
    setStatus(panel, "Passkeys are not available in this browser.", true);

    return;
  }

  button.disabled = true;
  setStatus(panel, message);
  try {
    await fn();
  } catch (err) {
    setStatus(panel, err.message || "Passkey operation failed.", true);
  } finally {
    button.disabled = false;
  }
}

async function postJSON(panel, path, body) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken(panel),
    },
    body: JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || "Passkey operation failed.");
  }

  return payload;
}

function csrfToken(panel) {
  return panel.querySelector('input[name="csrf_token"]').value;
}

function sameOriginPath(value) {
  if (typeof value === "string" && value.startsWith("/") && !value.startsWith("//")) {
    return value;
  }

  return "/new";
}

function setStatus(panel, message, isError = false) {
  const status = panel.querySelector("[data-passkey-status]");
  status.textContent = message;
  status.classList.toggle("error-text", isError);
}
