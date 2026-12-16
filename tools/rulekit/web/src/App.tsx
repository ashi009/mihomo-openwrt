import { useEffect, useState } from "react";
import { Monitor, Moon, Sun } from "lucide-react";
import { AuditView } from "@/components/AuditView";
import { DiffView } from "@/components/DiffView";
import { IntentView } from "@/components/IntentView";
import { SimulatorView } from "@/components/SimulatorView";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { TooltipProvider } from "@/components/ui/tooltip";
import { fetchOverview } from "@/lib/api";
import type { OverviewResponse } from "@/types/rulekit";

type TabId = "diff" | "sim" | "audit" | "intent";
type ThemeMode = "system" | "light" | "dark";

export function App() {
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>("diff");
  const [simHost, setSimHost] = useState<string | null>(null);
  const [theme, setTheme] = useState<ThemeMode>("system");

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
    } else {
      root.setAttribute("data-theme", theme);
    }
  }, [theme]);

  useEffect(() => {
    let active = true;
    fetchOverview()
      .then((data) => {
        if (!active) return;
        setOverview(data);
        if (!data.diff) {
          setTab("sim");
        }
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSimulateHost = (host: string) => {
    setSimHost(host);
    setTab("sim");
  };

  const cycleTheme = () => {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  };

  const ThemeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;

  return (
    <TooltipProvider>
      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as TabId)}
        className="min-h-screen bg-[var(--background)] text-[var(--foreground)]"
      >
        <header className="border-b border-[var(--border)] bg-[var(--surface)]">
          <div className="mx-auto max-w-7xl px-4 sm:px-6">
            <div className="flex h-14 items-center justify-between gap-4">
              <div className="flex min-w-0 items-baseline gap-3">
                <h1 className="text-[17px] font-semibold tracking-tight text-[var(--foreground)] whitespace-nowrap">
                  Rulekit Workbench
                </h1>
                {overview && (
                  <span className="hidden sm:inline font-mono text-[13px] text-[var(--muted-foreground)] truncate">
                    {overview.config_a ? `${overview.config_a.name} → ` : ""}
                    {overview.config_b.name}
                  </span>
                )}
              </div>

              <Button
                variant="outline"
                size="sm"
                onClick={cycleTheme}
                aria-label={`Theme: ${theme}`}
              >
                <ThemeIcon className="h-3.5 w-3.5" />
                <span className="capitalize">{theme}</span>
              </Button>
            </div>

            <TabsList aria-label="Rulekit workbench sections">
              <TabsTrigger value="diff">语义对比 (Diff)</TabsTrigger>
              <TabsTrigger value="sim">找路模拟器 (Simulator)</TabsTrigger>
              <TabsTrigger value="audit">规则审计 (Audit)</TabsTrigger>
              <TabsTrigger value="intent">意图与产物 (Intent)</TabsTrigger>
            </TabsList>
          </div>
        </header>

        <main className="mx-auto max-w-7xl px-4 sm:px-6 py-5">
          {error ? (
            <div className="rounded-lg border border-[var(--tone-reject)] bg-[var(--surface)] p-5 text-[14px]">
              <div className="font-semibold" style={{ color: "var(--tone-reject)" }}>
                无法连接 Rulekit 后端
              </div>
              <p className="mt-1 font-mono text-[13px] text-[var(--muted-foreground)]">{error}</p>
            </div>
          ) : !overview ? (
            <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-8 text-center text-[var(--muted-foreground)]">
              正在加载规则配置与全量语义对比…
            </div>
          ) : (
            <>
              <TabsContent value="diff">
                <DiffView
                  diff={overview.diff}
                  auditA={overview.audit_a}
                  auditB={overview.audit_b}
                  nameA={overview.config_a?.name}
                  nameB={overview.config_b.name}
                  onSimulateHost={handleSimulateHost}
                />
              </TabsContent>
              <TabsContent value="sim">
                <SimulatorView
                  initialTarget={simHost}
                  nameA={overview.config_a?.name}
                  nameB={overview.config_b.name}
                />
              </TabsContent>
              <TabsContent value="audit">
                <AuditView
                  auditA={overview.audit_a}
                  auditB={overview.audit_b}
                  nameA={overview.config_a?.name}
                  nameB={overview.config_b.name}
                  onSimulateHost={handleSimulateHost}
                />
              </TabsContent>
              <TabsContent value="intent">
                <IntentView
                  assertions={overview.assertions}
                  manifest={overview.manifest}
                  onSimulateHost={handleSimulateHost}
                />
              </TabsContent>
            </>
          )}
        </main>
      </Tabs>
    </TooltipProvider>
  );
}

export default App;
