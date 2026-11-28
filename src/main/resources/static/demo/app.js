"use strict";

// Demo of the API. Tokens live in memory only: reloading the page signs you out.
// Everything coming from the server is written with textContent, never as HTML.

const session = { token: null, refreshToken: null, mfaToken: null, username: null, role: null };
const ROLES = ["ADMIN", "MANAGER", "VIEWER"];
const ROUTES = [
  { title: "Reports", path: "/api/reports", needs: "Viewer and above" },
  { title: "Manager dashboard", path: "/api/manager/dashboard", needs: "Manager and above" },
  { title: "User administration", path: "/api/admin/users", needs: "Admin only" },
];

const $ = (selector) => document.querySelector(selector);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// ------------------------------------------------------------------ server calls

async function send(method, path, body) {
  const headers = {};
  if (body) headers["Content-Type"] = "application/json";
  if (session.token) headers.Authorization = "Bearer " + session.token;
  const response = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await response.text();
  return { ok: response.ok, status: response.status, data: text ? JSON.parse(text) : null };
}

/** A call made by a signed-in user: renews the access token once if it has expired. */
async function call(method, path, body) {
  let result = await send(method, path, body);
  if (result.status === 401 && session.token) {
    if (await renew()) result = await send(method, path, body);
    if (result.status === 401) {
      signOutLocally();
      toast("Your session has ended. Please sign in again.", true);
    }
  }
  return result;
}

async function renew() {
  if (!session.refreshToken) return false;
  const result = await send("POST", "/auth/refresh", { refreshToken: session.refreshToken });
  if (!result.ok) return false;
  keep(result.data);
  return true;
}

function messageOf(result) {
  const data = result.data;
  if (!data) return "Request failed (" + result.status + ")";
  return data.error || Object.values(data).join(". ");
}

// ------------------------------------------------------------------ screens

function show(view) {
  for (const id of ["view-auth", "view-mfa", "view-app"]) $("#" + id).hidden = id !== view;
}

function keep(auth) {
  session.token = auth.token;
  session.refreshToken = auth.refreshToken;
  session.username = auth.username;
  session.role = auth.role;
}

function enterApp(auth) {
  keep(auth);
  session.mfaToken = null;
  $("#who-name").textContent = session.username;
  $("#who-role").textContent = session.role;
  $("#who-avatar").textContent = session.username.charAt(0);
  $("#nav-admin").hidden = session.role !== "ADMIN";
  show("view-app");
  openPage("dashboard");
}

function signOutLocally() {
  session.token = session.refreshToken = session.mfaToken = session.username = session.role = null;
  document.querySelectorAll("form").forEach((form) => { form.reset(); showError(form, null); });
  $("#codes").replaceChildren();
  $("#qr").removeAttribute("src");
  $("#secret").textContent = "";
  show("view-auth");
}

function openPage(name) {
  for (const page of ["dashboard", "security", "admin"]) $("#page-" + page).hidden = page !== name;
  document.querySelectorAll("nav button").forEach((button) => {
    if (button.dataset.page === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  if (name === "dashboard") loadDashboard();
  if (name === "security") loadSecurity();
  if (name === "admin") loadUsers();
}

function showError(form, message) {
  const box = form.querySelector(".error");
  if (!box) return;
  box.textContent = message || "";
  box.hidden = !message;
}

let toastTimer;
function toast(message, bad) {
  const box = $("#toast");
  box.textContent = message;
  box.className = bad ? "bad" : "";
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, 3500);
}

/** Wires a form: disables its button during the request and shows the server message under it. */
function onSubmit(selector, action) {
  const form = $(selector);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    showError(form, null);
    try {
      const failure = await action(Object.fromEntries(new FormData(form)), form);
      if (failure) showError(form, failure);
    } catch (error) {
      showError(form, "The server cannot be reached.");
    } finally {
      button.disabled = false;
    }
  });
}

// ------------------------------------------------------------------ sign in

function chooseTab(signUp) {
  $("#form-signin").hidden = signUp;
  $("#form-signup").hidden = !signUp;
  $("#tab-signin").setAttribute("aria-selected", String(!signUp));
  $("#tab-signup").setAttribute("aria-selected", String(signUp));
}

$("#tab-signin").addEventListener("click", () => chooseTab(false));
$("#tab-signup").addEventListener("click", () => chooseTab(true));

onSubmit("#form-signin", async (values, form) => {
  const result = await send("POST", "/auth/login", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  if (result.data.mfaRequired) {
    session.mfaToken = result.data.mfaToken;
    show("view-mfa");
    $("#form-mfa input").focus();
  } else {
    enterApp(result.data);
  }
});

onSubmit("#form-signup", async (values, form) => {
  const result = await send("POST", "/auth/register", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  enterApp(result.data);
});

onSubmit("#form-mfa", async (values, form) => {
  const result = await send("POST", "/auth/mfa/verify", { mfaToken: session.mfaToken, code: values.code });
  if (!result.ok) return messageOf(result);
  form.reset();
  enterApp(result.data);
});

$("#mfa-back").addEventListener("click", signOutLocally);

$("#sign-out").addEventListener("click", async () => {
  if (session.refreshToken) await send("POST", "/auth/logout", { refreshToken: session.refreshToken });
  signOutLocally();
});

document.querySelectorAll("nav button").forEach((button) =>
  button.addEventListener("click", () => openPage(button.dataset.page)));

// ------------------------------------------------------------------ presentation

const how = $("#how");
$("#how-open").addEventListener("click", () => how.showModal());
how.querySelectorAll("[data-close]").forEach((button) => button.addEventListener("click", () => how.close()));
// A click on the dimmed background lands on the dialog itself.
how.addEventListener("click", (event) => { if (event.target === how) how.close(); });

// ------------------------------------------------------------------ public demo

/** Online, the visitor needs to know which accounts exist. Locally, nothing is added to the page. */
async function offerSharedAccounts() {
  const result = await send("GET", "/demo/info");
  if (!result.ok || !result.data.publicDemo) return;
  const buttons = result.data.accounts.map((account) => {
    const label = account.role.charAt(0) + account.role.slice(1).toLowerCase() + " (" + account.username + ")";
    return actionButton(label, "ghost", () => {
      chooseTab(false);
      $("#form-signin [name=username]").value = account.username;
      $("#form-signin [name=password]").value = result.data.password;
      $("#form-signin").requestSubmit();
    });
  });
  $("#quick-accounts").replaceChildren(...buttons);
  $("#quick").hidden = false;
  $("#public-banner").hidden = false;
  $(".note").textContent = "Public demo. All accounts are fictional.";
  document.body.classList.add("public");
  $("#form-signup [name=email]").placeholder = "you@example.com";
}

offerSharedAccounts();

// ------------------------------------------------------------------ dashboard

async function loadDashboard() {
  document.querySelectorAll("#ladder li").forEach((item) =>
    item.classList.toggle("mine", item.dataset.role === session.role));
  const cards = await Promise.all(ROUTES.map(async (route) => {
    const result = await call("GET", route.path);
    const card = element("article", undefined, "card route " + (result.ok ? "allowed" : "denied"));
    const outcome = result.ok ? "200 Allowed" : result.status + " Forbidden";
    const detail = result.ok
      ? (Array.isArray(result.data) ? result.data.length + " accounts returned" : "Allowed for " + result.data.allowedFor)
      : messageOf(result);
    card.append(
      element("h3", route.title),
      element("code", "GET " + route.path),
      element("p", route.needs),
      element("span", outcome, "pill " + (result.ok ? "on" : "bad")),
      element("p", detail),
    );
    return card;
  }));
  $("#routes").replaceChildren(...cards);
}

// ------------------------------------------------------------------ two-factor

function showSecurity(panel) {
  for (const id of ["mfa-off", "mfa-enrol", "mfa-codes", "mfa-on"]) $("#" + id).hidden = id !== panel;
}

async function loadSecurity() {
  const result = await call("GET", "/api/mfa");
  if (!result.ok) return;
  $("#remaining").textContent = result.data.backupCodesRemaining;
  showSecurity(result.data.enabled ? "mfa-on" : "mfa-off");
}

function showCodes(codes) {
  $("#codes").replaceChildren(...codes.map((code) => element("li", code)));
  showSecurity("mfa-codes");
}

onSubmit("#form-setup", async (values, form) => {
  const result = await call("POST", "/api/mfa/setup", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  $("#qr").src = result.data.qrCodeDataUri;
  $("#secret").textContent = result.data.secret.match(/.{1,4}/g).join(" ");
  showSecurity("mfa-enrol");
});

onSubmit("#form-enable", async (values, form) => {
  const result = await call("POST", "/api/mfa/enable", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  $("#qr").removeAttribute("src");
  $("#secret").textContent = "";
  showCodes(result.data.backupCodes);
});

onSubmit("#form-regenerate", async (values, form) => {
  const result = await call("POST", "/api/mfa/backup-codes", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  showCodes(result.data.backupCodes);
});

onSubmit("#form-disable", async (values, form) => {
  const result = await call("POST", "/api/mfa/disable", values);
  if (!result.ok) return messageOf(result);
  form.reset();
  toast("Two-factor authentication is off");
  await loadSecurity();
});

$("#copy-codes").addEventListener("click", async () => {
  await navigator.clipboard.writeText([...document.querySelectorAll("#codes li")].map((li) => li.textContent).join("\n"));
  toast("Backup codes copied");
});

$("#codes-done").addEventListener("click", () => {
  $("#codes").replaceChildren();
  loadSecurity();
});

// ------------------------------------------------------------------ administration

async function change(method, path, body, success) {
  const result = await call(method, path, body);
  toast(result.ok ? success : messageOf(result), !result.ok);
  await loadUsers();
}

function actionButton(label, className, onClick) {
  const button = element("button", label, "small " + className);
  button.type = "button";
  button.addEventListener("click", onClick);
  return button;
}

function userRow(user) {
  const base = "/api/admin/users/" + user.id;
  const locked = user.loginLockedUntil && new Date(user.loginLockedUntil) > new Date();

  const identity = element("td");
  identity.append(element("strong", user.username), element("span", user.email, "email"));

  const select = element("select");
  select.setAttribute("aria-label", "Role of " + user.username);
  select.append(...ROLES.map((role) => new Option(role, role, false, role === user.role)));
  select.addEventListener("change", () =>
    change("PUT", base + "/role", { role: select.value }, user.username + " is now " + select.value));
  const role = element("td");
  role.append(select);

  const status = element("td");
  if (!user.enabled) status.append(element("span", "Disabled", "pill bad"));
  else if (locked) status.append(element("span", "Locked", "pill wait"));
  else status.append(element("span", "Active", "pill on"));

  const factor = element("td");
  factor.append(element("span", user.mfaEnabled ? "On" : "Off", "pill " + (user.mfaEnabled ? "on" : "off")));

  const buttons = element("div", undefined, "row");
  if (locked) {
    buttons.append(actionButton("Unlock", "primary",
      () => change("POST", base + "/unlock", undefined, user.username + " is unlocked")));
  }
  if (user.mfaEnabled) {
    buttons.append(actionButton("Reset 2FA", "ghost",
      () => change("DELETE", base + "/mfa", undefined, "Two-factor reset for " + user.username)));
  }
  buttons.append(actionButton(user.enabled ? "Disable" : "Enable", user.enabled ? "danger" : "ghost",
    () => change("PUT", base + "/enabled", { enabled: !user.enabled },
      user.username + (user.enabled ? " is disabled" : " is enabled"))));
  const actions = element("td", undefined, "actions");
  actions.append(buttons);

  const row = element("tr");
  row.append(identity, role, status, factor, actions);
  return row;
}

async function loadUsers() {
  const result = await call("GET", "/api/admin/users");
  if (!result.ok) return;
  const users = [...result.data].sort((a, b) => a.id - b.id);
  $("#users").replaceChildren(...users.map(userRow));
}
