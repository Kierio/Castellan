"use client";

import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

// Chart conventions used throughout: 2px lines, recessive hairline grid,
// axis text in the muted ink, colour only on the marks, a legend whenever
// there are two or more series, and a tooltip on every chart.

export type Series = { key: string; label: string; color: string };

const axisTick = { fill: "var(--muted)", fontSize: 11 };
const tooltipStyle = {
  background: "var(--surface)",
  border: "1px solid var(--line)",
  borderRadius: 8,
  fontSize: 12,
  color: "var(--ink)",
  boxShadow: "0 4px 16px rgba(0,0,0,0.12)",
};

function Legend({ series, latest }: { series: Series[]; latest?: Record<string, number | null> }) {
  if (series.length < 2) return null;
  return (
    <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2">
      {series.map((s) => (
        <li key={s.key} className="flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded-full" style={{ background: s.color }} aria-hidden />
          {s.label}
          {latest?.[s.key] != null && (
            <span className="tabular font-medium text-ink">{latest[s.key]}</span>
          )}
        </li>
      ))}
    </ul>
  );
}

function DataTable({
  rows,
  series,
  xLabel,
}: {
  rows: Record<string, string | number | null>[];
  series: Series[];
  xLabel: string;
}) {
  return (
    <details className="mt-2 text-xs text-ink-2">
      <summary className="cursor-pointer select-none hover:text-ink">Show as table</summary>
      <div className="table-scroll mt-2 max-h-56 overflow-y-auto">
        <table className="tabular w-full text-left">
          <thead>
            <tr>
              <th className="py-1 pr-4 font-medium">{xLabel}</th>
              {series.map((s) => (
                <th key={s.key} className="py-1 pr-4 text-right font-medium">
                  {s.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={String(row.x)} className="border-t border-line">
                <td className="py-1 pr-4">{row.x}</td>
                {series.map((s) => (
                  <td key={s.key} className="py-1 pr-4 text-right">
                    {row[s.key] ?? "–"}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

/** Change over time for one or more series that share a unit. */
export function TrendChart({
  data,
  series,
  height = 220,
  unit = "",
  domain,
}: {
  /** One row per day: { x: "12 Nov", [series.key]: number } */
  data: Record<string, string | number | null>[];
  series: Series[];
  height?: number;
  unit?: string;
  domain?: [number, number];
}) {
  if (data.length < 2) {
    return (
      <p className="py-10 text-center text-sm text-ink-2">
        Not enough history yet. This chart fills in as daily snapshots accumulate.
      </p>
    );
  }
  const last = data[data.length - 1];
  const latest = Object.fromEntries(series.map((s) => [s.key, last[s.key] as number | null]));
  return (
    <div>
      <Legend series={series} latest={latest} />
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 6, right: 12, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis
              dataKey="x"
              tick={axisTick}
              tickLine={false}
              axisLine={{ stroke: "var(--axis)" }}
              minTickGap={48}
            />
            <YAxis
              tick={axisTick}
              tickLine={false}
              axisLine={false}
              width={40}
              allowDecimals={false}
              domain={domain ?? [0, "auto"]}
              tickFormatter={(v: number) => `${v}${unit}`}
            />
            <Tooltip
              contentStyle={tooltipStyle}
              cursor={{ stroke: "var(--axis)", strokeWidth: 1 }}
              formatter={(value, name) => [`${value}${unit}`, name]}
            />
            {series.map((s) => (
              <Line
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stroke={s.color}
                strokeWidth={2}
                strokeLinejoin="round"
                strokeLinecap="round"
                dot={false}
                activeDot={{ r: 4, stroke: "var(--surface)", strokeWidth: 2 }}
                connectNulls
                isAnimationActive={false}
              />
            ))}
          </LineChart>
        </ResponsiveContainer>
      </div>
      <DataTable rows={data} series={series} xLabel="Day" />
    </div>
  );
}

/** Counts per day as thin columns in a single hue. */
export function DayColumns({
  data,
  label,
  height = 160,
}: {
  data: { x: string; n: number }[];
  label: string;
  height?: number;
}) {
  const series = [{ key: "n", label, color: "var(--accent)" }];
  return (
    <div>
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 6, right: 4, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="var(--line)" vertical={false} />
            <XAxis
              dataKey="x"
              tick={axisTick}
              tickLine={false}
              axisLine={{ stroke: "var(--axis)" }}
              minTickGap={24}
            />
            <YAxis tick={axisTick} tickLine={false} axisLine={false} width={28} allowDecimals={false} />
            <Tooltip
              contentStyle={tooltipStyle}
              cursor={{ fill: "var(--wash)" }}
              formatter={(value) => [value, label]}
            />
            <Bar
              dataKey="n"
              name={label}
              fill="var(--accent)"
              maxBarSize={18}
              radius={[4, 4, 0, 0]}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <DataTable rows={data} series={series} xLabel="Day" />
    </div>
  );
}
