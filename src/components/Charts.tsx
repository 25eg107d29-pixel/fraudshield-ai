interface TrendPoint {
  day: string;
  count: number;
  avgScore: number;
  volume: number;
}

export function RiskTrendChart({ data }: { data: TrendPoint[] }) {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center rounded-md border border-dashed border-slate-200 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
        No transaction history available yet to plot trend.
      </div>
    );
  }

  const width = 620;
  const height = 210;
  const padL = 38;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const points = data.map((d, idx) => {
    const x = data.length === 1 ? padL + innerW / 2 : padL + (idx / (data.length - 1)) * innerW;
    const y = padT + innerH - (Math.min(100, Math.max(0, d.avgScore)) / 100) * innerH;
    return { ...d, x, y };
  });

  const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padT + innerH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

  return (
    <div className="w-full overflow-x-auto">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full min-w-[440px]" role="img" aria-label="Average risk score trend">
        {[0, 25, 50, 75, 100].map((tick) => {
          const y = padT + innerH - (tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} className="stroke-slate-200 dark:stroke-slate-800" strokeWidth="1" />
              <text x={padL - 8} y={y + 4} textAnchor="end" className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono tabular-nums">
                {tick}
              </text>
            </g>
          );
        })}

        {points.length > 1 && <path d={areaPath} className="fill-blue-600/10 dark:fill-blue-400/15" />}
        {points.length > 1 && <path d={linePath} fill="none" className="stroke-blue-700 dark:stroke-blue-400" strokeWidth="2.2" strokeLinejoin="round" />}

        {points.map((p) => (
          <g key={p.day}>
            <circle cx={p.x} cy={p.y} r="4" className="fill-white stroke-blue-700 dark:fill-slate-900 dark:stroke-blue-400" strokeWidth="2" />
            <title>{`${p.day}: Avg Risk ${p.avgScore}/100 · ${p.count} tx · $${p.volume.toLocaleString()}`}</title>
            <text x={p.x} y={height - 10} textAnchor="middle" className="fill-slate-500 dark:fill-slate-400 text-[10px] font-mono">
              {p.day.slice(5)}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

export function HorizontalDistributionBar({
  items
}: {
  items: Array<{ label: string; count: number; colorClass: string }>;
}) {
  const total = items.reduce((s, i) => s + i.count, 0);
  if (total === 0) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">No records to distribute.</p>;
  }

  return (
    <div className="space-y-3">
      {items.map((item) => {
        const pct = Math.round((item.count / total) * 100);
        return (
          <div key={item.label} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">{item.label}</span>
              <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                {item.count} ({pct}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-sm bg-slate-100 dark:bg-slate-800">
              <div className={`h-full ${item.colorClass}`} style={{ width: `${pct}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function HourlyActivityChart({ data }: { data: Array<{ hour: number; count: number }> }) {
  const max = Math.max(1, ...data.map((d) => d.count));
  return (
    <div className="space-y-2">
      <div className="flex h-32 items-end gap-1 border-b border-slate-200 pt-4 dark:border-slate-800">
        {data.map((d) => {
          const hPct = Math.round((d.count / max) * 100);
          return (
            <div key={d.hour} className="group relative flex flex-1 flex-col items-center justify-end h-full">
              <div
                className={`w-full rounded-t-sm transition-colors ${d.hour <= 4 && d.count > 0 ? 'bg-amber-600 dark:bg-amber-500' : 'bg-blue-700 dark:bg-blue-500'}`}
                style={{ height: `${Math.max(4, hPct)}%`, opacity: d.count === 0 ? 0.15 : 1 }}
                title={`${String(d.hour).padStart(2, '0')}:00 UTC — ${d.count} transaction(s)`}
              />
            </div>
          );
        })}
      </div>
      <div className="flex justify-between font-mono text-[10px] text-slate-500 dark:text-slate-400 tabular-nums">
        <span>00:00 UTC</span>
        <span>06:00</span>
        <span>12:00</span>
        <span>18:00</span>
        <span>23:00</span>
      </div>
    </div>
  );
}
