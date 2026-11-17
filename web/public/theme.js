// Applies the dashboard theme before first paint, so dark doesn't flash light.
// A file, not inline: the server's CSP allows only same-origin scripts.
// Same storage key as src/lib/theme.ts.
try {
  var t = localStorage.getItem("copan-theme");
  var d = t === "dark" || (t !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", d);
  document.documentElement.style.colorScheme = d ? "dark" : "light";
} catch {}
