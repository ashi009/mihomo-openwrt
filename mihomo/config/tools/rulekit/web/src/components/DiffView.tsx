import { useMemo, useState } from "react";
import { ArrowRight, Search } from "lucide-react";
import { FlowSankey, type FlowSelection } from "@/components/FlowSankey";
import { Input } from "@/components/ui/input";
import { Table, TableRegion } from "@/components/ui/table";
import type { AuditReport, DiffReport, SimRequest, TransitionBucket } from "@/types/rulekit";
import {
  classifyRouteTone,
  formatNumber,
  isOutboundChanged,
  toProbeSimRequest,
  toneColorVar,
} from "@/lib/semantics";

type DiffPlane = "route" | "bypass" | "dns";
type ProbeScope = "baseline" | "union";
type RouteFilter = "all" | "outbound" | "renamed" | "direct" | "ai" | "proxy" | "reject";

interface DiffViewProps {
  diff?: DiffReport;
  auditA?: AuditReport;
  auditB: AuditReport;
  nameA?: string;
  nameB: string;
  onSimulate: (query: SimRequest) => void;
}

export function DiffView({
  diff,
  auditA,
  auditB,
  nameA,
  nameB,
  onSimulate,
}: DiffViewProps) {
  const [plane, setPlane] = useState<DiffPlane>("route");
  const [scope, setScope] = useState<ProbeScope>("baseline");
  const [routeFilter, setRouteFilter] = useState<RouteFilter>("all");
  const [search, setSearch] = useState("");
  const [flowSelection, setFlowSelection] = useState<FlowSelection | null>(null);

  const activeDiff = useMemo(() => {
    if (!diff) return undefined;
    if (scope === "baseline" && diff.baseline_diff) {
      return diff.baseline_diff;
    }
    return diff;
  }, [diff, scope]);

  const buckets: TransitionBucket[] = useMemo(() => {
    if (!activeDiff) return [];
    switch (plane) {
      case "route":
        return activeDiff.route_changes ?? [];
      case "bypass":
        return activeDiff.dns_bypass_changes ?? [];
      case "dns":
        return activeDiff.dns_policy_changes ?? [];
    }
  }, [activeDiff, plane]);

  const filteredBuckets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return buckets.filter((b) => {
      if (plane === "route") {
        if (flowSelection?.from && b.from !== flowSelection.from) return false;
        if (flowSelection?.to && b.to !== flowSelection.to) return false;

        if (routeFilter === "outbound" && !isOutboundChanged(b.from, b.to)) return false;
        if (routeFilter === "renamed" && isOutboundChanged(b.from, b.to)) return false;
        if (routeFilter === "direct" && classifyRouteTone(b.to) !== "direct") return false;
        if (routeFilter === "ai" && classifyRouteTone(b.to) !== "ai") return false;
        if (routeFilter === "proxy" && classifyRouteTone(b.to) !== "proxy") return false;
        if (routeFilter === "reject" && classifyRouteTone(b.to) !== "reject") return false;
      }
      if (!q) return true;
      return (
        b.from.toLowerCase().includes(q) ||
        b.to.toLowerCase().includes(q) ||
        b.samples.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [buckets, plane, flowSelection, routeFilter, search]);

  const maxBucketCount = useMemo(
    () => filteredBuckets.reduce((m, b) => Math.max(m, b.count), 1),
    [filteredBuckets],
  );

  if (!diff) {
    return (
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-6 text-[var(--muted-foreground)]">
        未提供 Baseline 配置 (`-a`)，请切换到 Simulator、Audit 或 Intent &amp; Rules 视图查看当前配置。
      </div>
    );
  }

  const bypassDirectCount = (activeDiff?.dns_bypass_changes ?? [])
    .filter((b) => b.to === "direct")
    .reduce((sum, b) => sum + b.count, 0);

  return (
    <div className="space-y-5">
      {/* Compact single-row KPI comparison strip separated by 1px dividers */}
      <div className="grid grid-cols-2 md:grid-cols-5 rounded-lg border border-[var(--border)] bg-[var(--surface)] divide-y md:divide-y-0 md:divide-x divide-[var(--border)]">
        <MetricCell
          label="顶层规则"
          value={`${diff.metrics_a.rule_count} → ${diff.metrics_b.rule_count}`}
          sub={`${nameA ?? "A"} vs ${nameB}`}
        />
        <MetricCell
          label="Classical 规则集"
          value={`${diff.metrics_a.classical_providers} → ${diff.metrics_b.classical_providers}`}
          sub={`MRS ${diff.metrics_b.domain_providers} domain / ${diff.metrics_b.ipcidr_providers} ip`}
          tone={diff.metrics_b.classical_providers === 0 ? "direct" : "warn"}
        />
        <MetricCell
          label="跨目标遮蔽"
          value={`${auditA?.summary.shadowing_pairs ?? 0} → ${auditB.summary.shadowing_pairs}`}
          sub={`${auditA?.summary.shadowed_entries ?? 0} → ${auditB.summary.shadowed_entries} 条目`}
          tone={auditB.summary.shadowing_pairs === 0 ? "direct" : "warn"}
        />
        <MetricCell
          label="新增内核直连"
          value={`+${formatNumber(bypassDirectCount)}`}
          sub="较 Baseline 新增 direct"
          tone="direct"
        />
        <MetricCell
          label={scope === "baseline" && diff.baseline_diff ? "旧配置探针 (A)" : "全量探针 (A ∪ B)"}
          value={formatNumber(activeDiff?.total_probes ?? diff.total_probes)}
          sub={`未变化 ${formatNumber(activeDiff?.unchanged_probes ?? diff.unchanged_probes)}`}
        />
      </div>

      {/* Controls bar: plane selector + probe scope + semantic filter + search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div
            role="group"
            aria-label="Diff plane"
            className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface)] p-0.5"
          >
            {(
              [
                ["route", `路由迁移 (${(activeDiff?.route_changes ?? []).length})`],
                ["bypass", `DNS Bypass (${(activeDiff?.dns_bypass_changes ?? []).length})`],
                ["dns", `DNS 策略 (${(activeDiff?.dns_policy_changes ?? []).length})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={plane === key}
                onClick={() => {
                  setPlane(key);
                  setFlowSelection(null);
                }}
                className={`rounded px-2.5 py-1 text-[13px] font-medium cursor-pointer transition-[background-color,color] duration-150 ${
                  plane === key
                    ? "bg-[var(--subtle)] text-[var(--foreground)]"
                    : "text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {diff.baseline_diff && (
            <div
              role="group"
              aria-label="Probe scope"
              className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface)] p-0.5"
            >
              {(
                [
                  ["baseline", "旧配置探针 (A)"],
                  ["union", "全量并集 (A ∪ B)"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={scope === key}
                  onClick={() => {
                    setScope(key);
                    setFlowSelection(null);
                  }}
                  className={`rounded px-2.5 py-1 text-[13px] font-medium cursor-pointer transition-[background-color,color] duration-150 ${
                    scope === key
                      ? "bg-[var(--subtle)] text-[var(--foreground)]"
                      : "text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          )}

          {plane === "route" && (
            <label className="inline-flex items-center gap-2 text-[13px] text-[var(--muted-foreground)]">
              <span>分类</span>
              <select
                value={routeFilter}
                onChange={(e) => setRouteFilter(e.target.value as RouteFilter)}
                className="h-8 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 text-[13px] text-[var(--foreground)]"
              >
                <option value="all">全部变化</option>
                <option value="outbound">仅真实出口变化 (Outbound Changed)</option>
                <option value="renamed">仅策略组归并 (Renamed Group)</option>
                <option value="direct">流向直连 (Direct)</option>
                <option value="ai">流向 AI</option>
                <option value="proxy">流向代理 (Proxy)</option>
                <option value="reject">流向拦截 (Reject)</option>
              </select>
            </label>
          )}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-[var(--muted-foreground)]" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索策略组或域名样本…"
            className="pl-8"
          />
        </div>
      </div>

      {plane === "route" && (
        <FlowSankey
          buckets={activeDiff?.route_changes ?? []}
          selection={flowSelection}
          onSelect={setFlowSelection}
        />
      )}

      <TableRegion label="规则语义迁移明细">
        <Table>
          <thead>
            <tr>
              <th>旧状态 ({nameA ?? "Baseline"})</th>
              <th>新状态 ({nameB})</th>
              <th className="text-right">探针数</th>
              <th>代表域名 / IP（点击进入 Simulator 找路）</th>
            </tr>
          </thead>
          <tbody>
            {filteredBuckets.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 text-center text-[var(--muted-foreground)]">
                  当前筛选条件下无匹配迁移项
                </td>
              </tr>
            ) : (
              filteredBuckets.map((b) => {
                const ratio = Math.max(4, Math.round((b.count / maxBucketCount) * 100));
                const toTone = classifyRouteTone(b.to);
                const outboundChanged = plane !== "route" || isOutboundChanged(b.from, b.to);
                return (
                  <tr key={`${b.from}->${b.to}`}>
                    <td data-label="旧状态" className="min-w-[200px]">
                      <span className="font-medium text-[var(--foreground)]">{b.from}</span>
                    </td>
                    <td data-label="新状态" className="min-w-[210px]">
                      <div className="flex items-center gap-1.5">
                        <ArrowRight
                          className="h-3.5 w-3.5 shrink-0"
                          style={{ color: toneColorVar(toTone) }}
                        />
                        <span
                          className="font-medium"
                          style={{
                            color: outboundChanged ? toneColorVar(toTone) : "var(--foreground)",
                          }}
                        >
                          {b.to}
                        </span>
                      </div>
                    </td>
                    <td data-label="探针数" className="min-w-[110px] text-right tabular-nums">
                      <div className="font-semibold text-[var(--foreground)]">
                        {formatNumber(b.count)}
                      </div>
                      <div className="mt-1 ml-auto h-1 w-20 overflow-hidden rounded-full bg-[var(--subtle)]">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${ratio}%`,
                            backgroundColor: toneColorVar(toTone),
                          }}
                        />
                      </div>
                    </td>
                    <td data-label="样本">
                      <div className="flex flex-wrap gap-1.5">
                        {b.samples.map((s) => (
                          <button
                            key={s}
                            type="button"
                            onClick={() => onSimulate(toProbeSimRequest(s))}
                            className="rounded border border-[var(--border)] bg-[var(--background)] px-1.5 py-0.5 font-mono text-[12px] text-[var(--foreground)] hover:border-[var(--accent)] hover:text-[var(--accent)] cursor-pointer transition-[border-color,color] duration-150"
                          >
                            {s}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </Table>
      </TableRegion>
    </div>
  );
}

function MetricCell({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: string;
  sub: string;
  tone?: "direct" | "warn";
}) {
  return (
    <div className="px-4 py-3">
      <div className="text-[13px] text-[var(--muted-foreground)]">{label}</div>
      <div
        className="mt-0.5 text-[18px] font-semibold tracking-tight tabular-nums"
        style={tone ? { color: toneColorVar(tone) } : undefined}
      >
        {value}
      </div>
      <div className="mt-0.5 text-[12px] text-[var(--muted-foreground)] truncate">{sub}</div>
    </div>
  );
}
