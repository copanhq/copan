import { Link } from "react-router";
import { Empty } from "@/components/layout";

export function NotFound() {
  return (
    <Empty>
      <p>This page doesn't exist.</p>
      <Link to="/" className="text-foreground underline">
        Back to the overview
      </Link>
    </Empty>
  );
}
