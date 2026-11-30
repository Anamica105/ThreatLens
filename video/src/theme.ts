import { loadFont as loadInter } from "@remotion/google-fonts/Inter";
import { loadFont as loadJakarta } from "@remotion/google-fonts/PlusJakartaSans";

export const INTER = loadInter("normal", { weights: ["400", "500", "600"], subsets: ["latin"] }).fontFamily;
export const JAKARTA = loadJakarta("normal", { weights: ["600", "700", "800"], subsets: ["latin"] }).fontFamily;

/** SOC Dark palette, matching the app's tokens. */
export const C = {
  bg: "#070b16", bg2: "#0d1424", panel: "#111a2e", line: "#22304a", text: "#eef2f8", muted: "#9aa8c0", faint: "#64748b",
  accent: "#7c83ff", accentSoft: "rgba(124,131,255,0.16)", lead: "#2dd4bf", leadSoft: "rgba(45,212,191,0.14)",
  danger: "#f87171", warning: "#fbbf24", success: "#34d399",
};

/** Layout of the 1920x1080 frame: screen on the left, callout column on the right, captions at the bottom. */
export const L = {
  screen: { x: 64, y: 104, w: 1328, h: 747 },     // 16:9
  column: { x: 1424, y: 104, w: 432 },
  captions: { y: 884, h: 150 },
};
