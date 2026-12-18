import { Table, TableRegion } from "@/components/ui/table";
import type { AssertionStatus, ManifestView, SimRequest } from "@/types/rulekit";
import { formatBytes, formatNumber, toneColorVar } from "@/lib/semantics";

interface IntentViewProps {
  assertions?: AssertionStatus[];
  manifest?: ManifestView;
  onSimulate: (query: SimRequest) => void;
}

export function IntentView({ assertions, manifest, onSimulate }: IntentViewProps) {
  const cases = assertions ?? [];
  const passedCount = cases.filter((c) => c.passed).length;

  return (
    <div className="space-y-6">
      <section className="space-y-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-[15px] font-semibold text-[var(--foreground)]">
            意图断言校验 (mihomo/config/rules/assertions.yaml)
          </h2>
          <span
            className="text-[13px] font-semibold tabular-nums"
            style={{
              color: toneColorVar(passedCount === cases.length ? "direct" : "reject"),
            }}
          >
            {passedCount} / {cases.length} 通过
          </span>
        </div>

        <TableRegion label="意图断言表">
          <Table>
            <thead>
              <tr>
                <th>用例</th>
                <th>测试域名</th>
                <th>状态</th>
                <th>实际规则目标</th>
                <th>DNS Bypass</th>
                <th>DNS 策略</th>
              </tr>
            </thead>
            <tbody>
              {cases.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-[var(--muted-foreground)]">
                    未加载 assertions.yaml
                  </td>
                </tr>
              ) : (
                cases.map((item) => (
                  <tr key={item.assertion.name || item.assertion.host}>
                    <td data-label="用例" className="font-mono">
                      {item.assertion.name}
                    </td>
                    <td data-label="测试域名">
                      <button
                        type="button"
                        onClick={() =>
                          onSimulate({
                            host: item.assertion.host,
                            ip: item.assertion.ip,
                            port: item.assertion.port,
                            network: item.assertion.network,
                            select: item.assertion.select,
                          })
                        }
                        className="font-mono text-[var(--accent)] hover:underline cursor-pointer"
                      >
                        {item.assertion.host || item.assertion.ip}
                      </button>
                    </td>
                    <td data-label="状态" className="font-semibold">
                      <span
                        style={{
                          color: toneColorVar(item.passed ? "direct" : "reject"),
                        }}
                      >
                        {item.passed ? "PASS" : "FAIL"}
                      </span>
                    </td>
                    <td data-label="规则目标" className="font-medium">
                      {item.result.match?.target ?? "—"}
                    </td>
                    <td data-label="DNS Bypass" className="font-mono">
                      {item.result.dns_bypass_decided
                        ? item.result.dns_bypass_direct
                          ? "direct"
                          : "capture"
                        : "undecided"}
                    </td>
                    <td data-label="DNS 策略" className="font-mono">
                      {item.result.dns_policy ?? "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </Table>
        </TableRegion>
      </section>

      {manifest && (
        <section className="space-y-2">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-[15px] font-semibold text-[var(--foreground)]">
              编译产物与意图清单 (mihomo/config/rules/manifest.yaml)
            </h2>
            {manifest.generated_at && (
              <span className="font-mono text-[12px] text-[var(--muted-foreground)]">
                构建时间: {manifest.generated_at}
              </span>
            )}
          </div>

          <TableRegion label="编译规则集清单">
            <Table>
              <thead>
                <tr>
                  <th>规则集</th>
                  <th>类型</th>
                  <th>业务意图 (Intent)</th>
                  <th>上游输入 / 排除</th>
                  <th className="text-right">条目数</th>
                  <th className="text-right">体积</th>
                </tr>
              </thead>
              <tbody>
                {(manifest.sets ?? []).map((s) => (
                  <tr key={s.name}>
                    <td data-label="规则集" className="font-mono font-medium">
                      <div>{s.name}</div>
                      {s.sha256 && (
                        <div className="text-[12px] text-[var(--muted-foreground)]">
                          {s.sha256.slice(0, 12)}
                        </div>
                      )}
                    </td>
                    <td data-label="类型" className="font-mono">
                      {s.behavior}
                    </td>
                    <td data-label="业务意图" className="max-w-md text-[var(--foreground)]">
                      {s.intent || "—"}
                    </td>
                    <td data-label="来源与排除" className="font-mono text-[12px]">
                      <div>in: {[...(s.inputs ?? []), ...(s.inline ? [`inline(${s.inline.length})`] : [])].join(", ")}</div>
                      {((s.excludes && s.excludes.length > 0) || (s.exclude_inline && s.exclude_inline.length > 0)) && (
                        <div className="text-[var(--muted-foreground)]">
                          exclude: {[
                            ...(s.excludes ?? []),
                            ...(s.exclude_inline?.length
                              ? [`inline(${s.exclude_inline.length}): ${s.exclude_inline.join(", ")}`]
                              : []),
                          ].join(", ")}
                        </div>
                      )}
                    </td>
                    <td data-label="条目数" className="text-right tabular-nums">
                      <div>{s.count != null ? formatNumber(s.count) : "—"}</div>
                      {s.pruned_or_merged ? (
                        <div className="whitespace-nowrap text-[12px] text-[var(--muted-foreground)]">
                          -{formatNumber(s.pruned_or_merged)} 化简
                        </div>
                      ) : null}
                    </td>
                    <td data-label="体积" className="text-right tabular-nums font-mono">
                      {formatBytes(s.bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </TableRegion>
        </section>
      )}
    </div>
  );
}
