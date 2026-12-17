import { $, api, showLogin } from "./app.js";
import { icon } from "./icons.js";

// Change the password of the logged-in user. The server asks for the
// current password again and ends all other sessions of the user.
const dialog = $("#password-dialog");
const form = $("#password-form");
const error = $("#password-error");
const done = $("#password-done");
const opener = $("#change-password");

const keyIcon = icon("key");
keyIcon.classList.add("password-icon");
opener.prepend(keyIcon);

function reset() {
  form.reset();
  error.textContent = "";
  done.textContent = "";
}

function close() {
  reset();
  dialog.close();
}

opener.addEventListener("click", () => {
  reset();
  form.elements.user.value = $("#who").textContent;
  dialog.showModal();
  form.elements.current.focus();
});
$("#password-cancel").addEventListener("click", close);
dialog.addEventListener("cancel", reset);

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const { current, new: next, confirm } = form.elements;
  error.textContent = "";
  done.textContent = "";
  if (next.value !== confirm.value) {
    error.textContent = "The new passwords do not match.";
    confirm.focus();
    return;
  }
  const buttons = [...form.querySelectorAll("button")];
  buttons.forEach((b) => { b.disabled = true; });
  try {
    const result = await api("/api/me/password", { method: "POST", body: { current: current.value, new: next.value } });
    if (result.relogin) {
      close();
      showLogin();
      return;
    }
    const user = form.elements.user.value;
    form.reset();
    form.elements.user.value = user;
    done.textContent = "Password changed. Other sessions of this user were logged out.";
  } catch (e) {
    // An expired session already switched to the login screen.
    if (e.message === "login required") { close(); return; }
    error.textContent = e.message;
    current.value = "";
    current.focus();
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
});
