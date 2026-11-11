import horizontal from "@/assets/copan-lockup-horizontal-color-on-dark.svg";
import vertical from "@/assets/copan-lockup-vertical-color-on-dark.svg";

/** The Ýaşuly mark with the "çopan" wordmark, for dark backgrounds. Size it with a height class. */
export function Lockup({ className, stacked = false }: { className?: string; stacked?: boolean }) {
  return <img src={stacked ? vertical : horizontal} alt="çopan" className={className} />;
}
