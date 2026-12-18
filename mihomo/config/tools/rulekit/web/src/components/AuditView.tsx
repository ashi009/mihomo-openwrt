import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Table, TableRegion } from "@/components/ui/table";
import type { AuditReport, SimRequest } from "@/types/rulekit";
import { formatNumber, toProbeSimRequest, toneColorVar } from "@/lib/semantics";

interface AuditViewProps {
  auditA?: AuditReport;
  auditB: AuditReport;
  nameA?: string;
  nameB: string;
  onSimulate: (query: SimRequest) => void;
}

export function AuditView({
  auditA,
  auditB,
  nameA,
  nameB,
  onSimulate,
}: AuditViewProps) {
  const [target, setTarget] = useState<"a" | "b">(auditA ? "a" : "b");
  const [search, setSearch] = useState("");

  const active = target === "a" && auditA ? auditA : auditB;
  const q = search.trim().toLowerCase();

  const shadowing = useMemo(() => {
    const list = active.shadowing ?? [];
    if (!q) return list;
    return list.filter(
      (f) =>
        f.earlier_rule.toLowerCase().includes(q) ||
        f.later_rule.toLowerCase().includes(q) ||
        f.samples.some((s) => s.toLowerCase().includes(q)),
    );
  }, [active, q]);

  const nonMRS = useMemo(() => {
    const list = active.non_mrs ?? [];
    if (!q) return list;
    return list.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.classification.toLowerCase().includes(q) ||
        (p.unsupported_samples ?? []).some((s) => s.toLowerCase().includes(q)),
    );
  }, [active, q]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="Audit target configuration"
          className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface)] p-0.5"
        >
          {auditA && (
            <button
              type="button"
              aria-pressed={target === "a"}
              onClick={() => setTarget("a")}
              className={`rounded px-3 py-1 text-[13px] font-medium cursor-pointer ${
                target === "a"
                  ? "bg-[var(--subtle)] text-[var(--foreground)]"
                  : "text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
              }`}
            >
              Baseline ({nameA ?? "A"})
            </button>
          )}
          <button
            type="button"
            aria-pressed={target === "b"}
            onClick={() => setTarget("b")}
            className={`rounded px-3 py-1 text-[13px] font-medium cursor-pointer ${
              target === "b"
                ? "bg-[var(--subtle)] text-[var(--foreground)]"
                : "text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
            }`}
          >
            Candidate ({nameB})
          </button>
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-[var(--muted-foreground)]" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="过滤规则、Provider 或样本…"
            className="pl-8"
          />
        </div>
      </div>

      {/* Summary strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 rounded-lg border border-[var(--border)] bg-[var(--surface)] divide-y md:divide-y-0 md:divide-x divide-[var(--border)]">
        <div className="px-4 py-3">
          <div className="text-[13px] text-[var(--muted-foreground)]">规则 / Provider</div>
          <div className="mt-0.5 text-[18px] font-semibold tabular-nums">
            {active.summary.total_rules} / {active.summary.total_providers}
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[13px] text-[var(--muted-foreground)]">跨目标遮蔽对</div>
          <div
            className="mt-0.5 text-[18px] font-semibold tabular-nums"
            style={{
              color: toneColorVar(active.summary.shadowing_pairs === 0 ? "direct" : "warn"),
            }}
          >
            {active.summary.shadowing_pairs} 对 ({formatNumber(active.summary.shadowed_entries)} 条)
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[13px] text-[var(--muted-foreground)]">DNS Bypass 受阻直连规则</div>
          <div
            className="mt-0.5 text-[18px] font-semibold tabular-nums"
            style={{
              color: toneColorVar(active.summary.dns_bypass_blocked === 0 ? "direct" : "reject"),
            }}
          >
            {active.summary.dns_bypass_blocked} 条
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[13px] text-[var(--muted-foreground)]">Classical Providers</div>
          <div
            className="mt-0.5 text-[18px] font-semibold tabular-nums"
            style={{
              color: toneColorVar(active.summary.non_mrs_providers === 0 ? "direct" : "warn"),
            }}
          >
            {active.summary.non_mrs_providers} 个
          </div>
        </div>
      </div>

      {/* DNS Bypass */}
      {active.dns_bypass && (
        <section className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4 space-y-2">
          <h2 className="text-[15px] font-semibold text-[var(--foreground)]">
            内核 DNS Bypass 屏障检查
          </h2>
          {active.dns_bypass.barrier_index < 0 ? (
            <p className="text-[13px]" style={{ color: toneColorVar("direct") }}>
              未发现非 domain 屏障规则。
            </p>
          ) : (
            <div className="space-y-2 text-[13px]">
              <div>
                <span className="text-[var(--muted-foreground)]">首个非 domain 屏障: </span>
                <code className="font-mono text-[var(--foreground)]">
                  rule[{active.dns_bypass.barrier_index}] {active.dns_bypass.barrier_rule} (
                  {active.dns_bypass.barrier_behavior})
                </code>
              </div>
              {(active.dns_bypass.blocked_direct_rules ?? []).length === 0 ? (
                <p style={{ color: toneColorVar("direct") }}>
                  所有直连域名规则均位于屏障之前，MatchDomainDirect 全链路有效。
                </p>
              ) : (
                <div>
                  <div className="mb-1.5 font-medium" style={{ color: toneColorVar("reject") }}>
                    被阻断的直连规则 ({active.dns_bypass.blocked_direct_rules!.length}):
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {active.dns_bypass.blocked_direct_rules!.map((r) => (
                      <code
                        key={r}
                        className="rounded border border-[var(--border)] bg-[var(--background)] px-2 py-0.5 font-mono text-[12px]"
                      >
                        {r}
                      </code>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Shadowing table */}
      <section className="space-y-2">
        <h2 className="text-[15px] font-semibold text-[var(--foreground)]">
          跨目标遮蔽 ({shadowing.length})
        </h2>
        <TableRegion label="跨目标规则遮蔽明细">
          <Table>
            <thead>
              <tr>
                <th>高优先级规则</th>
                <th>被遮蔽规则</th>
                <th className="text-right">条目数</th>
                <th>样本</th>
              </tr>
            </thead>
            <tbody>
              {shadowing.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-[var(--muted-foreground)]">
                    无跨目标规则遮蔽
                  </td>
                </tr>
              ) : (
                shadowing.map((f) => (
                  <tr key={`${f.earlier_index}->${f.later_index}`}>
                    <td data-label="高优先级规则" className="font-mono">
                      <div>
                        #{f.earlier_index} {f.earlier_rule}
                      </div>
                      <div className="text-[12px] text-[var(--muted-foreground)]">
                        实际出站: {f.earlier_final}
                      </div>
                    </td>
                    <td data-label="被遮蔽规则" className="font-mono">
                      <div>
                        #{f.later_index} {f.later_rule}
                      </div>
                      <div className="text-[12px] text-[var(--muted-foreground)]">
                        实际出站: {f.later_final}
                      </div>
                    </td>
                    <td data-label="条目数" className="text-right tabular-nums font-semibold">
                      {formatNumber(f.count)}
                    </td>
                    <td data-label="样本">
                      <div className="flex flex-wrap gap-1">
                        {f.samples.slice(0, 8).map((s) => {
                          const host = extractSampleHost(s);
                          return host ? (
                            <button
                              key={s}
                              type="button"
                              onClick={() => onSimulate(toProbeSimRequest(host))}
                              className="rounded border border-[var(--border)] bg-[var(--background)] px-1.5 py-0.5 font-mono text-[12px] hover:border-[var(--accent)] hover:text-[var(--accent)] cursor-pointer"
                            >
                              {s}
                            </button>
                          ) : (
                            <code
                              key={s}
                              className="rounded border border-[var(--border)] bg-[var(--background)] px-1.5 py-0.5 font-mono text-[12px]"
                            >
                              {s}
                            </code>
                          );
                        })}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </Table>
        </TableRegion>
      </section>

      {/* Non-MRS table */}
      <section className="space-y-2">
        <h2 className="text-[15px] font-semibold text-[var(--foreground)]">
          非 .mrs Classical Providers ({nonMRS.length})
        </h2>
        <TableRegion label="Classical rule-providers 清单">
          <Table>
            <thead>
              <tr>
                <th>名称</th>
                <th>可转换分类</th>
                <th className="text-right">总数</th>
                <th>规则类型分布</th>
                <th>非 .mrs 条目样例</th>
              </tr>
            </thead>
            <tbody>
              {nonMRS.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-[var(--muted-foreground)]">
                    所有 rule-provider 均已采用纯 domain / ipcidr (.mrs)
                  </td>
                </tr>
              ) : (
                nonMRS.map((p) => (
                  <tr key={p.name}>
                    <td data-label="名称" className="font-mono font-medium">
                      {p.name}
                    </td>
                    <td data-label="分类" className="font-mono">
                      {p.classification}
                    </td>
                    <td data-label="总数" className="text-right tabular-nums">
                      {formatNumber(p.total_rules)}
                    </td>
                    <td data-label="类型分布" className="font-mono text-[12px]">
                      {Object.entries(p.type_counts)
                        .sort(([a], [b]) => a.localeCompare(b))
                        .map(([k, v]) => `${k}=${v}`)
                        .join(", ")}
                    </td>
                    <td data-label="样例" className="font-mono text-[12px] text-[var(--muted-foreground)]">
                      {(p.unsupported_samples ?? []).slice(0, 5).join("; ") || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </Table>
        </TableRegion>
      </section>
    </div>
  );
}

function extractSampleHost(raw: string): string | null {
  if (raw.includes(",")) {
    const parts = raw.split(",");
    if (parts.length >= 2 && (parts[0] === "DOMAIN" || parts[0] === "DOMAIN-SUFFIX")) {
      return parts[1].trim();
    }
    return null;
  }
  if (raw.startsWith("+.")) return raw.slice(2);
  if (raw.startsWith(".")) return `sub${raw}`;
  return raw;
}
