import { cn } from "@/lib/utils";

/** Ýaşuly: elder in a tall curly telpek with a beard; one eye closed, one open in mint. */
export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={cn("size-8", className)} aria-hidden="true">
      <rect width="64" height="64" rx="14" fill="var(--ink)" />
      <path d="M14 30c0-12 7-22 18-22s18 10 18 22z" fill="var(--paper)" />
      <g fill="var(--ink)" opacity=".28">
        <circle cx="22" cy="18" r="2.6" />
        <circle cx="30" cy="13.5" r="2.6" />
        <circle cx="38" cy="15" r="2.6" />
        <circle cx="44" cy="22" r="2.6" />
        <circle cx="26" cy="24" r="2.6" />
        <circle cx="35" cy="22" r="2.6" />
        <circle cx="18" cy="26" r="2.4" />
        <circle cx="43" cy="28" r="2.2" />
      </g>
      <path d="M17 30h30v6c0 10-6.5 18-15 18s-15-8-15-18z" fill="var(--cream)" />
      <path d="M19 40c3 3 7 4.5 13 4.5s10-1.5 13-4.5c0 9-5.5 16-13 16s-13-7-13-16z" fill="var(--paper)" />
      <path d="M23.5 36.5q3-2.2 6 0" fill="none" stroke="var(--ink)" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="39" cy="36" r="3.2" fill="var(--mint)" />
    </svg>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return <span className={cn("font-semibold tracking-tight lowercase", className)}>çopan</span>;
}
