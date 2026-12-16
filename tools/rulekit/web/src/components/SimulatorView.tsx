import { useEffect, useState, type FormEvent } from "react";
import { Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableRegion } from "@/components/ui/table";
import { runSimulation } from "@/lib/api";
import { classifyRouteTone, toneColorVar } from "@/lib/semantics";
import type { Result, SimResponse } from "@/types/rulekit";

const PRESETS = [
  "openaiassets.blob.core.windows.net",
  "copilot.microsoft.com",
  "apple-relay.apple.com",
  "updates.cdn-apple.com",
  "st.dl.bscstorage.net",
  "steamcommunity.com",
  "gemini.google.com",
  "www.baidu.com",
  "ad-plus.cn",
  "derp1.tailscale.com",
];

interface SimulatorViewProps {
  initialTarget?: string | null;
  nameA?: string;
  nameB: string;
}

function isIPLiteral(v: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || v.includes(":");
}

export function SimulatorView({ initialTarget, nameA, nameB }: SimulatorViewProps) {
  const [target, setTarget] = useState(initialTarget || "openaiassets.blob.core.windows.net");
  const [ipOverride, setIpOverride] = useState("");
  const [port, setPort] = useState("443");
  const [network, setNetwork] = useState<"tcp" | "udp">("tcp");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resp, setResp] = useState<SimResponse | null>(null);

  const execute = async (rawTarget: string, ipVal = ipOverride) => {
    const trimmed = rawTarget.trim();
    if (!trimmed && !ipVal.trim()) return;

    const isIP = isIPLiteral(trimmed);
    const parsedPort = Number(port) > 0 && Number(port) <= 65535 ? Number(port) : undefined;

    setLoading(true);
    setError(null);
    try {
      const data = await runSimulation({
        host: isIP ? "" : trimmed,
        ip: isIP ? trimmed : ipVal.trim() || undefined,
        port: parsedPort,
        network,
        all: true,
      });
      setResp(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = initialTarget?.trim() || "openaiassets.blob.core.windows.net";
    setTarget(t);
    setIpOverride("");
    void execute(t, "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialTarget]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void execute(target);
  };

  return (
    <div className="space-y-5">
      <form
        onSubmit={handleSubmit}
        className="flex flex-wrap items-end gap-2.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4"
      >
        <label className="flex-1 min-w-[220px] space-y-1">
          <span className="block text-[13px] font-medium text-[var(--muted-foreground)]">
            域名或 IP
          </span>
          <Input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="例如 copilot.microsoft.com 或 110.242.68.66"
            className="font-mono"
          />
        </label>

        <label className="w-36 space-y-1">
          <span className="block text-[13px] font-medium text-[var(--muted-foreground)]">
            目标 IP（可选）
          </span>
          <Input
            value={ipOverride}
            onChange={(e) => setIpOverride(e.target.value)}
            placeholder="例如 1.1.1.1"
            className="font-mono"
          />
        </label>

        <label className="w-24 space-y-1">
          <span className="block text-[13px] font-medium text-[var(--muted-foreground)]">
            端口
          </span>
          <Input
            value={port}
            onChange={(e) => setPort(e.target.value)}
            placeholder="443"
            className="font-mono tabular-nums"
          />
        </label>

        <div className="space-y-1">
          <span className="block text-[13px] font-medium text-[var(--muted-foreground)]">
            协议
          </span>
          <div
            role="group"
            aria-label="Network protocol"
            className="inline-flex h-8 rounded-md border border-[var(--border)] bg-[var(--background)] p-0.5"
          >
            {(["tcp", "udp"] as const).map((proto) => (
              <button
                key={proto}
                type="button"
                aria-pressed={network === proto}
                onClick={() => setNetwork(proto)}
                className={`rounded px-2.5 text-[13px] font-medium uppercase cursor-pointer ${
                  network === proto
                    ? "bg-[var(--surface)] text-[var(--foreground)]"
                    : "text-[var(--muted-foreground)]"
                }`}
              >
                {proto}
              </button>
            ))}
          </div>
        </div>

        <Button type="submit" disabled={loading}>
          <Play className="h-3.5 w-3.5" />
          {loading ? "模拟中…" : "模拟找路"}
        </Button>

        <div className="basis-full pt-1 flex flex-wrap items-center gap-1.5">
          <span className="text-[12px] text-[var(--muted-foreground)] mr-1">快捷样例:</span>
          {PRESETS.map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => {
                setTarget(preset);
                setIpOverride("");
                void execute(preset, "");
              }}
              className="rounded border border-[var(--border)] bg-[var(--background)] px-2 py-0.5 font-mono text-[12px] text-[var(--muted-foreground)] hover:border-[var(--accent)] hover:text-[var(--foreground)] cursor-pointer transition-[border-color,color] duration-150"
            >
              {preset}
            </button>
          ))}
        </div>
      </form>

      {error && (
        <div className="rounded-lg border border-[var(--tone-reject)] bg-[var(--surface)] p-3 text-[13px] text-[var(--tone-reject)]">
          {error}
        </div>
      )}

      {resp && (
        <div className={`grid gap-4 ${resp.a ? "lg:grid-cols-2" : "grid-cols-1"}`}>
          {resp.a && (
            <TracePanel title={`Baseline · ${nameA ?? "A"}`} result={resp.a} />
          )}
          <TracePanel title={`Candidate · ${nameB}`} result={resp.b} />
        </div>
      )}
    </div>
  );
}

function TracePanel({ title, result }: { title: string; result: Result }) {
  const finalTone = classifyRouteTone(result.final_outbound || result.match?.target || "");
  const bypassText = !result.dns_bypass_enabled
    ? "未开启"
    : !result.dns_bypass_decided
      ? `未决定 · 阻断于 ${result.dns_bypass_barrier ?? "未知规则"}`
      : result.dns_bypass_direct
        ? "直连绕过 (@dns4_direct)"
        : "保持捕获 (@dns4_capture)";

  const bypassTone = !result.dns_bypass_enabled
    ? "proxy"
    : !result.dns_bypass_decided
      ? "warn"
      : result.dns_bypass_direct
        ? "direct"
        : "proxy";

  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] overflow-hidden">
      <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--subtle)] px-4 py-2.5">
        <span className="font-semibold text-[14px] text-[var(--foreground)]">{title}</span>
        <span
          className="font-semibold text-[13px]"
          style={{ color: toneColorVar(finalTone) }}
        >
          {result.final_outbound || "DIRECT"}
        </span>
      </div>

      <dl className="divide-y divide-[var(--border)] text-[13px]">
        <Row label="命中规则">
          {result.matched && result.match ? (
            <div className="space-y-0.5">
              <div className="font-mono text-[var(--foreground)]">
                rule[{result.match.index}] {result.match.rule}
              </div>
              {result.match.entry && (
                <div className="font-mono text-[12px] text-[var(--muted-foreground)]">
                  匹配条目: {result.match.entry}
                </div>
              )}
            </div>
          ) : (
            <span className="text-[var(--muted-foreground)]">无匹配</span>
          )}
        </Row>

        <Row label="策略链展开">
          <span className="font-medium text-[var(--foreground)]">
            {(result.target_chain ?? []).join(" → ") || "DIRECT"}
          </span>
        </Row>

        <Row label="内核 DNS Bypass">
          <span className="font-medium" style={{ color: toneColorVar(bypassTone) }}>
            {bypassText}
          </span>
        </Row>

        <Row label="DNS 分流策略">
          <div className="space-y-0.5">
            <div className="font-mono text-[var(--foreground)]">
              {result.dns_policy || "—"}
            </div>
            {result.dns_servers && result.dns_servers.length > 0 && (
              <div className="font-mono text-[12px] text-[var(--muted-foreground)] break-all">
                {result.dns_servers.join(", ")}
              </div>
            )}
          </div>
        </Row>
      </dl>

      {result.all_matches && result.all_matches.length > 0 && (
        <div className="border-t border-[var(--border)]">
          <div className="px-4 py-2 text-[12px] font-semibold text-[var(--muted-foreground)] bg-[var(--subtle)]">
            全部候选命中 ({result.all_matches.length})
          </div>
          <TableRegion label={`${title} 全部候选命中`} className="border-0 rounded-none">
            <Table stackOnMobile={false}>
              <thead>
                <tr>
                  <th>顺序</th>
                  <th>规则</th>
                  <th>命中条目</th>
                </tr>
              </thead>
              <tbody>
                {result.all_matches.map((m, idx) => (
                  <tr
                    key={`${m.index}-${m.rule}`}
                    className={idx === 0 ? "font-medium" : "text-[var(--muted-foreground)]"}
                  >
                    <td className="tabular-nums">
                      #{m.index}
                      {idx === 0 ? " (生效)" : " (被遮蔽)"}
                    </td>
                    <td className="font-mono">{m.rule}</td>
                    <td className="font-mono">{m.entry || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </TableRegion>
        </div>
      )}
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[120px_1fr] gap-3 px-4 py-2.5">
      <dt className="text-[var(--muted-foreground)]">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}
