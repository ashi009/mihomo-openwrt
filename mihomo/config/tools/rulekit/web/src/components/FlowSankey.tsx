import { useMemo, useState } from "react";
import type { TransitionBucket } from "@/types/rulekit";
import { classifyRouteTone, formatNumber, toneColorVar } from "@/lib/semantics";

export interface FlowSelection {
  from?: string;
  to?: string;
}

interface FlowSankeyProps {
  buckets: TransitionBucket[];
  selection: FlowSelection | null;
  onSelect: (sel: FlowSelection | null) => void;
}

interface NodeLayout {
  name: string;
  total: number;
  y: number;
  h: number;
  color: string;
}

interface RibbonLayout {
  key: string;
  from: string;
  to: string;
  count: number;
  path: string;
  color: string;
  midY: number;
}

const MAX_NODES = 8;
const OTHER_LABEL = "其他分组";

export function FlowSankey({ buckets, selection, onSelect }: FlowSankeyProps) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const [hoveredNode, setHoveredNode] = useState<{ side: "from" | "to"; name: string } | null>(null);

  const layout = useMemo(() => {
    if (buckets.length === 0) return null;

    const fromTotals = new Map<string, number>();
    const toTotals = new Map<string, number>();
    for (const b of buckets) {
      fromTotals.set(b.from, (fromTotals.get(b.from) ?? 0) + b.count);
      toTotals.set(b.to, (toTotals.get(b.to) ?? 0) + b.count);
    }

    const topFrom = new Set(
      [...fromTotals.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, MAX_NODES)
        .map(([k]) => k),
    );
    const topTo = new Set(
      [...toTotals.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, MAX_NODES)
        .map(([k]) => k),
    );

    const grouped = new Map<string, { from: string; to: string; count: number }>();
    for (const b of buckets) {
      const f = topFrom.has(b.from) ? b.from : OTHER_LABEL;
      const t = topTo.has(b.to) ? b.to : OTHER_LABEL;
      const key = `${f}\0${t}`;
      const existing = grouped.get(key);
      if (existing) {
        existing.count += b.count;
      } else {
        grouped.set(key, { from: f, to: t, count: b.count });
      }
    }

    const leftMap = new Map<string, number>();
    const rightMap = new Map<string, number>();
    let totalCount = 0;
    for (const edge of grouped.values()) {
      leftMap.set(edge.from, (leftMap.get(edge.from) ?? 0) + edge.count);
      rightMap.set(edge.to, (rightMap.get(edge.to) ?? 0) + edge.count);
      totalCount += edge.count;
    }
    if (totalCount === 0) return null;

    const leftSorted = [...leftMap.entries()].sort((a, b) => {
      if (a[0] === OTHER_LABEL) return 1;
      if (b[0] === OTHER_LABEL) return -1;
      return b[1] - a[1];
    });
    const rightSorted = [...rightMap.entries()].sort((a, b) => {
      if (a[0] === OTHER_LABEL) return 1;
      if (b[0] === OTHER_LABEL) return -1;
      return b[1] - a[1];
    });

    const topPad = 14;
    const bottomPad = 14;
    const nodeGap = 10;
    const svgHeight = 360;
    const usableLeft = svgHeight - topPad - bottomPad - nodeGap * Math.max(0, leftSorted.length - 1);
    const usableRight = svgHeight - topPad - bottomPad - nodeGap * Math.max(0, rightSorted.length - 1);

    const placeNodes = (
      items: [string, number][],
      usable: number,
    ): { list: NodeLayout[]; map: Map<string, NodeLayout> } => {
      const rawHeights = items.map(([, c]) => Math.max(8, (c / totalCount) * usable));
      const sumRaw = rawHeights.reduce((a, b) => a + b, 0);
      const scale = sumRaw > usable ? usable / sumRaw : 1;

      const list: NodeLayout[] = [];
      const map = new Map<string, NodeLayout>();
      let y = topPad;
      items.forEach(([name, total], i) => {
        const h = rawHeights[i] * scale;
        const node: NodeLayout = {
          name,
          total,
          y,
          h,
          color: name === OTHER_LABEL ? "var(--muted-foreground)" : toneColorVar(classifyRouteTone(name)),
        };
        list.push(node);
        map.set(name, node);
        y += h + nodeGap;
      });
      return { list, map };
    };

    const left = placeNodes(leftSorted, usableLeft);
    const right = placeNodes(rightSorted, usableRight);

    const leftOffset = new Map<string, number>();
    const rightOffset = new Map<string, number>();
    for (const n of left.list) leftOffset.set(n.name, n.y);
    for (const n of right.list) rightOffset.set(n.name, n.y);

    const edgesSorted = [...grouped.entries()]
      .map(([key, v]) => ({ key, ...v }))
      .sort((a, b) => {
        const lnA = left.map.get(a.from)!.y;
        const lnB = left.map.get(b.from)!.y;
        if (lnA !== lnB) return lnA - lnB;
        return right.map.get(a.to)!.y - right.map.get(b.to)!.y;
      });

    const x0 = 236;
    const x1 = 684;
    const cx0 = 400;
    const cx1 = 520;

    const ribbons: RibbonLayout[] = edgesSorted.map((edge) => {
      const ln = left.map.get(edge.from)!;
      const rn = right.map.get(edge.to)!;
      const lh = (edge.count / ln.total) * ln.h;
      const rh = (edge.count / rn.total) * rn.h;

      const y0a = leftOffset.get(edge.from)!;
      const y0b = y0a + lh;
      leftOffset.set(edge.from, y0b);

      const y1a = rightOffset.get(edge.to)!;
      const y1b = y1a + rh;
      rightOffset.set(edge.to, y1b);

      const path = [
        `M ${x0} ${y0a}`,
        `C ${cx0} ${y0a}, ${cx1} ${y1a}, ${x1} ${y1a}`,
        `L ${x1} ${y1b}`,
        `C ${cx1} ${y1b}, ${cx0} ${y0b}, ${x0} ${y0b}`,
        "Z",
      ].join(" ");

      return {
        key: edge.key,
        from: edge.from,
        to: edge.to,
        count: edge.count,
        path,
        color: edge.to === OTHER_LABEL ? ln.color : rn.color,
        midY: (y0a + y0b + y1a + y1b) / 4,
      };
    });

    return {
      svgHeight,
      x0,
      x1,
      leftNodes: left.list,
      rightNodes: right.list,
      ribbons,
    };
  }, [buckets]);

  if (!layout) {
    return null;
  }

  const activeRibbon = layout.ribbons.find((r) => r.key === hoveredKey);

  const isRibbonHighlighted = (r: RibbonLayout) => {
    if (hoveredKey) return r.key === hoveredKey;
    if (hoveredNode) {
      return hoveredNode.side === "from" ? r.from === hoveredNode.name : r.to === hoveredNode.name;
    }
    if (selection) {
      if (selection.from && selection.to) return r.from === selection.from && r.to === selection.to;
      if (selection.from) return r.from === selection.from;
      if (selection.to) return r.to === selection.to;
    }
    return true;
  };

  const hasFocus = Boolean(hoveredKey || hoveredNode || selection);

  const handleNodeClick = (side: "from" | "to", name: string) => {
    if (name === OTHER_LABEL) return;
    if (side === "from") {
      onSelect(selection?.from === name && !selection.to ? null : { from: name });
    } else {
      onSelect(selection?.to === name && !selection.from ? null : { to: name });
    }
  };

  const handleRibbonClick = (r: RibbonLayout) => {
    const nextFrom = r.from === OTHER_LABEL ? undefined : r.from;
    const nextTo = r.to === OTHER_LABEL ? undefined : r.to;
    if (!nextFrom && !nextTo) return;
    if (selection?.from === nextFrom && selection?.to === nextTo) {
      onSelect(null);
    } else {
      onSelect({ from: nextFrom, to: nextTo });
    }
  };

  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[13px]">
        <div className="font-medium text-[var(--foreground)]">
          路由流向迁移 (Baseline → Candidate)
        </div>
        <div className="text-[var(--muted-foreground)] tabular-nums">
          {activeRibbon ? (
            <span>
              <span className="text-[var(--foreground)]">{activeRibbon.from}</span>
              {" → "}
              <span className="text-[var(--foreground)]">{activeRibbon.to}</span>
              {` · ${formatNumber(activeRibbon.count)} probes`}
            </span>
          ) : selection ? (
            <button
              type="button"
              onClick={() => onSelect(null)}
              className="text-[var(--accent)] hover:underline cursor-pointer"
            >
              已筛选：{selection.from ?? "*"} → {selection.to ?? "*"}（点击清除）
            </button>
          ) : (
            <span>点击左侧节点、右侧节点或连线可筛选下方迁移明细</span>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 920 ${layout.svgHeight}`}
        className="block w-full h-auto min-h-[240px]"
        role="img"
        aria-label="Baseline to Candidate routing flow diagram"
      >
        <g>
          {layout.ribbons.map((r) => {
            const active = isRibbonHighlighted(r);
            return (
              <path
                key={r.key}
                d={r.path}
                fill={r.color}
                fillOpacity={hasFocus ? (active ? 0.65 : 0.08) : 0.34}
                stroke={active && hoveredKey === r.key ? r.color : "none"}
                strokeWidth={1}
                className="cursor-pointer transition-[fill-opacity] duration-150"
                onMouseEnter={() => setHoveredKey(r.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() => handleRibbonClick(r)}
              />
            );
          })}
        </g>

        <g>
          {layout.leftNodes.map((n) => (
            <g
              key={`L-${n.name}`}
              className={n.name === OTHER_LABEL ? "" : "cursor-pointer"}
              onMouseEnter={() => setHoveredNode({ side: "from", name: n.name })}
              onMouseLeave={() => setHoveredNode(null)}
              onClick={() => handleNodeClick("from", n.name)}
            >
              <rect
                x={layout.x0 - 10}
                y={n.y}
                width={10}
                height={n.h}
                rx={2}
                fill={n.color}
              />
              <text
                x={layout.x0 - 18}
                y={n.y + n.h / 2}
                dy="0.35em"
                textAnchor="end"
                fill="var(--foreground)"
                fontSize="12"
                fontWeight="500"
              >
                {`${truncate(n.name, 26)} (${formatNumber(n.total)})`}
              </text>
            </g>
          ))}
        </g>

        <g>
          {layout.rightNodes.map((n) => (
            <g
              key={`R-${n.name}`}
              className={n.name === OTHER_LABEL ? "" : "cursor-pointer"}
              onMouseEnter={() => setHoveredNode({ side: "to", name: n.name })}
              onMouseLeave={() => setHoveredNode(null)}
              onClick={() => handleNodeClick("to", n.name)}
            >
              <rect
                x={layout.x1}
                y={n.y}
                width={10}
                height={n.h}
                rx={2}
                fill={n.color}
              />
              <text
                x={layout.x1 + 18}
                y={n.y + n.h / 2}
                dy="0.35em"
                textAnchor="start"
                fill="var(--foreground)"
                fontSize="12"
                fontWeight="500"
              >
                {`${truncate(n.name, 26)} (${formatNumber(n.total)})`}
              </text>
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}

function truncate(s: string, max: number): string {
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}
