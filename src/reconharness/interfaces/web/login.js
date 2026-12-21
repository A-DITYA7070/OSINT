"use strict";
const form = document.getElementById("login");
const error = document.getElementById("error");
const submit = document.getElementById("submit");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  try {
    const res = await fetch("/auth/login", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-RH-Request": "1" },
      body: JSON.stringify({ username: document.getElementById("username").value,
        password: document.getElementById("password").value }) });
    if (res.ok) { location.replace("/"); return; }
    let data = null;
    try { data = await res.json(); } catch (err) { data = null; }
    error.textContent = (data && typeof data.error === "string" && data.error) || "Sign-in failed (" + res.status + ").";
  } catch (err) {
    error.textContent = "Cannot reach the server.";
  }
  error.hidden = false;
  submit.disabled = false;
  document.getElementById("password").value = "";
  document.getElementById("password").focus();
});
