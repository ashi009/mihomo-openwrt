export type SemanticTone = "direct" | "ai" | "reject" | "proxy" | "warn";

export function classifyRouteTone(label: string): SemanticTone {
  const s = label.toLowerCase();
  if (s.includes("reject") || s.includes("广告") || s.includes("净化")) {
    return "reject";
  }
  if (s.includes("ai") || s.includes("google ai")) {
    return "ai";
  }
  if (s.includes("direct") || s.includes("直连") || s.includes("tailscale")) {
    return "direct";
  }
  if (s.includes("undecided")) {
    return "warn";
  }
  return "proxy";
}

export function toneColorVar(tone: SemanticTone): string {
  switch (tone) {
    case "direct":
      return "var(--tone-direct)";
    case "ai":
      return "var(--tone-ai)";
    case "reject":
      return "var(--tone-reject)";
    case "warn":
      return "var(--tone-warn)";
    default:
      return "var(--tone-proxy)";
  }
}

export function extractFinalBracket(state: string): string {
  const m = state.match(/\[([^\]]+)\]\s*$/);
  return m ? m[1] : state;
}

export function isOutboundChanged(from: string, to: string): boolean {
  return extractFinalBracket(from) !== extractFinalBracket(to);
}

export function formatBytes(bytes?: number): string {
  if (bytes == null || bytes === 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}
