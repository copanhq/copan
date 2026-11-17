// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useSyncExternalStore } from "react";

// public/theme.js applies the same key before first paint; keep them in step.
const KEY = "copan-theme";

export type Theme = "light" | "dark" | "system";

const media = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

function read(): Theme {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

let choice = read();

function resolve(t: Theme): "light" | "dark" {
  return t === "system" ? (media.matches ? "dark" : "light") : t;
}

function apply() {
  const dark = resolve(choice) === "dark";
  const root = document.documentElement;
  if (root.classList.contains("dark") !== dark) {
    // Swap colours at once rather than animating every transition-colors element.
    const css = document.createElement("style");
    css.textContent = "*,*::before,*::after{transition:none!important}";
    document.head.appendChild(css);
    root.classList.toggle("dark", dark);
    root.style.colorScheme = dark ? "dark" : "light";
    void getComputedStyle(root).opacity;
    requestAnimationFrame(() => css.remove());
  }
  listeners.forEach((l) => l());
}

apply(); // in case public/theme.js didn't run
media.addEventListener("change", apply);
// Another tab changed it.
window.addEventListener("storage", (e) => {
  if (e.key !== KEY && e.key !== null) return;
  choice = read();
  apply();
});

export function setTheme(t: Theme) {
  choice = t;
  try {
    if (t === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, t);
  } catch {
    // Storage off (private mode): the choice lasts for this page only.
  }
  apply();
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

const snapshot = () => `${choice}:${resolve(choice)}`;

/** The chosen theme and what it resolves to now. */
export function useTheme() {
  const [theme, resolved] = useSyncExternalStore(subscribe, snapshot).split(":") as [Theme, "light" | "dark"];
  return { theme, resolved, setTheme };
}
