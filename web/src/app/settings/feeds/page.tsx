import { redirect } from "next/navigation";

/** Feed health moved into Settings → Sources (the feed registry). */
export default function FeedsSettings() {
  redirect("/settings/sources");
}
