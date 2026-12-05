export const DEFAULT_TAB = "dashboard";

export const FORWARD_SECTIONS = ["redirect", "port", "dns"] as const;
export type ForwardSection = (typeof FORWARD_SECTIONS)[number];

/** Old links that moved: #streams is now #forward/port. */
const MOVED: Record<string, string> = { streams: "forward/port" };

/** The location hash split into tab and section, e.g. "#forward/dns" -> ["forward", "dns"]. */
export function readHash(): { tab: string; section: string | undefined } {
  const raw = window.location.hash.replace(/^#/, "") || DEFAULT_TAB;
  const [tab, section] = (MOVED[raw] ?? raw).split("/");
  return { tab, section };
}

export const TOOLS_SECTIONS = ["preflight", "dns", "connect", "ssl", "route"] as const;
export type ToolsSection = (typeof TOOLS_SECTIONS)[number];

export function toolsSection(section: string | undefined): ToolsSection {
  return TOOLS_SECTIONS.find(s => s === section) ?? "dns";
}

export function forwardSection(section: string | undefined): ForwardSection {
  return FORWARD_SECTIONS.find(s => s === section) ?? "redirect";
}
