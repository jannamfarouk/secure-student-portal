// Confirmation prompts for destructive actions (kept out of inline handlers so CSP can forbid inline script).
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});
