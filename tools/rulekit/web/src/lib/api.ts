import type { OverviewResponse, SimRequest, SimResponse } from "@/types/rulekit";

export async function fetchOverview(): Promise<OverviewResponse> {
  const res = await fetch("/api/overview");
  if (!res.ok) {
    throw new Error(`GET /api/overview failed (${res.status})`);
  }
  return res.json();
}

export async function runSimulation(req: SimRequest): Promise<SimResponse> {
  const res = await fetch("/api/sim", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `POST /api/sim failed (${res.status})`);
  }
  return res.json();
}
