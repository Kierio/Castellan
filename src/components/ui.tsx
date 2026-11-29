import Link from "next/link";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "@/lib/cn";
import { SEVERITY_LABEL, toSeverity, type Severity } from "@/lib/severity";

// ── Layout ─────────────────────────────────────────────────────────────

export function PageHeader({
  title,
  description,
  actions,
  back,
}: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  back?: { href: string; label: string };
}) {
  return (
    <header className="mb-6">
      {back && (
        <Link
          href={back.href}
          className="no-print mb-2 inline-flex items-center gap-1 text-xs text-ink-2 hover:text-ink"
        >
          <ChevronLeft className="size-3.5" aria-hidden />
          {back.label}
        </Link>
      )}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1 max-w-3xl text-sm text-ink-2">{description}</p>}
        </div>
        {actions && <div className="no-print flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

export function Card({
  title,
  description,
  action,
  children,
  className,
  flush = false,
}: {
  title?: string;
  description?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  /** Remove body padding, for tables that run edge to edge. */
  flush?: boolean;
}) {
  return (
    <section className={cn("rounded-lg border border-line bg-surface", className)}>
      {(title || action) && (
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold">{title}</h2>}
            {description && <p className="mt-0.5 text-xs text-ink-2">{description}</p>}
          </div>
          {action}
        </div>
      )}
      <div className={flush ? "" : "p-4"}>{children}</div>
    </section>
  );
}

export function EmptyState({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="px-4 py-10 text-center">
      <p className="text-sm font-medium">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-md text-sm text-ink-2">{children}</p>}
    </div>
  );
}

// ── Badges ─────────────────────────────────────────────────────────────

export type Tone = "neutral" | "accent" | "good" | "warning" | "serious" | "critical";

const TONE: Record<Tone, { wash: string; dot: string }> = {
  neutral: { wash: "bg-wash", dot: "bg-low" },
  accent: { wash: "bg-accent-wash", dot: "bg-accent" },
  good: { wash: "bg-good-wash", dot: "bg-good" },
  warning: { wash: "bg-warning-wash", dot: "bg-warning" },
  serious: { wash: "bg-serious-wash", dot: "bg-serious" },
  critical: { wash: "bg-critical-wash", dot: "bg-critical" },
};

/** Coloured dot plus label. The text stays in ink so it is readable in both themes. */
export function Badge({
  tone = "neutral",
  children,
  dot = true,
}: {
  tone?: Tone;
  children: React.ReactNode;
  dot?: boolean;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium text-ink",
        TONE[tone].wash,
      )}
    >
      {dot && <span className={cn("size-2 shrink-0 rounded-full", TONE[tone].dot)} aria-hidden />}
      {children}
    </span>
  );
}

export const SEVERITY_TONE: Record<Severity, Tone> = {
  4: "critical",
  3: "serious",
  2: "warning",
  1: "neutral",
  0: "neutral",
};

export function SeverityBadge({ severity }: { severity: number }) {
  const s = toSeverity(severity);
  return <Badge tone={SEVERITY_TONE[s]}>{SEVERITY_LABEL[s]}</Badge>;
}

export function ToneDot({ tone }: { tone: Tone }) {
  return <span className={cn("inline-block size-2 rounded-full", TONE[tone].dot)} aria-hidden />;
}

// ── Buttons & links ────────────────────────────────────────────────────

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

export function buttonClass(variant: ButtonVariant = "secondary", size: "sm" | "md" = "md") {
  return cn(
    "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60",
    size === "sm" ? "h-7 px-2.5 text-xs" : "h-9 px-3.5 text-sm",
    variant === "primary" && "bg-accent-solid text-white hover:bg-accent",
    variant === "secondary" && "border border-line bg-surface text-ink hover:bg-wash",
    variant === "ghost" && "text-ink-2 hover:bg-wash hover:text-ink",
    variant === "danger" && "border border-critical/50 bg-surface text-ink hover:bg-critical-wash",
  );
}

export function LinkButton({
  href,
  children,
  variant = "secondary",
  size = "md",
  external = false,
}: {
  href: string;
  children: React.ReactNode;
  variant?: ButtonVariant;
  size?: "sm" | "md";
  external?: boolean;
}) {
  if (external) {
    return (
      <a href={href} target="_blank" rel="noopener noreferrer" className={buttonClass(variant, size)}>
        {children}
      </a>
    );
  }
  return (
    <Link href={href} className={buttonClass(variant, size)}>
      {children}
    </Link>
  );
}

export const linkClass = "text-accent-ink underline-offset-2 hover:underline";

// ── Figures ────────────────────────────────────────────────────────────

/** 12-ish point trend line for a stat tile. De-emphasised, last point marked. */
export function Sparkline({ values, className }: { values: number[]; className?: string }) {
  if (values.length < 2) return null;
  const w = 96;
  const h = 28;
  const pad = 3;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values.map((v, i) => {
    const x = pad + (i * (w - pad * 2)) / (values.length - 1);
    const y = h - pad - ((v - min) / span) * (h - pad * 2);
    return [x, y] as const;
  });
  const [lx, ly] = pts[pts.length - 1];
  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      width={w}
      height={h}
      className={className}
      role="img"
      aria-label={`Trend from ${Math.round(values[0])} to ${Math.round(values[values.length - 1])}`}
    >
      <polyline
        points={pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ")}
        fill="none"
        stroke="var(--accent-soft)"
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      <circle cx={lx} cy={ly} r="3" fill="var(--accent)" stroke="var(--surface)" strokeWidth="1.5" />
    </svg>
  );
}

export function StatTile({
  label,
  value,
  sub,
  tone,
  href,
  trend,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  /** Status of this figure; shown as a labelled dot, not as coloured text. */
  tone?: Tone;
  href?: string;
  trend?: number[];
}) {
  const body = (
    <>
      <div className="flex items-center gap-1.5 text-xs text-ink-2">
        {tone && <ToneDot tone={tone} />}
        {label}
      </div>
      <div className="mt-1 flex items-end justify-between gap-2">
        <div className="text-2xl font-semibold leading-tight tracking-tight">{value}</div>
        {trend && trend.length > 1 && <Sparkline values={trend} className="shrink-0" />}
      </div>
      {sub && <div className="mt-1 text-xs text-ink-2">{sub}</div>}
    </>
  );
  const cls = "block rounded-lg border border-line bg-surface p-4";
  return href ? (
    <Link href={href} className={cn(cls, "transition-colors hover:bg-wash")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

/** Ratio against a limit. The track is a lighter step of the fill's own hue. */
export function Meter({
  value,
  max = 100,
  tone = "accent",
  label,
}: {
  value: number;
  max?: number;
  tone?: Tone;
  label: string;
}) {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  return (
    <div
      className={cn("h-2 w-full overflow-hidden rounded-full", TONE[tone].wash)}
      role="meter"
      aria-label={label}
      aria-valuenow={Math.round(pct)}
      aria-valuemin={0}
      aria-valuemax={100}
    >
      <div className={cn("h-full rounded-full", TONE[tone].dot)} style={{ width: `${pct}%` }} />
    </div>
  );
}

// ── Tables ─────────────────────────────────────────────────────────────

export function Table({ children }: { children: React.ReactNode }) {
  return (
    <div className="table-scroll">
      <table className="w-full border-collapse text-left text-sm">{children}</table>
    </div>
  );
}

export function Th({
  children,
  className,
  align = "left",
}: {
  children?: React.ReactNode;
  className?: string;
  align?: "left" | "right";
}) {
  return (
    <th
      scope="col"
      className={cn(
        "whitespace-nowrap border-b border-line px-4 py-2 text-xs font-medium text-ink-2",
        align === "right" && "text-right",
        className,
      )}
    >
      {children}
    </th>
  );
}

export function Td({
  children,
  className,
  align = "left",
}: {
  children?: React.ReactNode;
  className?: string;
  align?: "left" | "right";
}) {
  return (
    <td
      className={cn(
        "border-b border-line px-4 py-2.5 align-top",
        align === "right" && "tabular text-right",
        className,
      )}
    >
      {children}
    </td>
  );
}

export function Pagination({
  page,
  pageCount,
  total,
  hrefFor,
}: {
  page: number;
  pageCount: number;
  total: number;
  hrefFor: (page: number) => string;
}) {
  if (pageCount <= 1) {
    return <p className="px-4 py-2.5 text-xs text-ink-2">{total} shown</p>;
  }
  return (
    <div className="flex items-center justify-between px-4 py-2.5 text-xs text-ink-2">
      <span>
        Page {page} of {pageCount} · {total} total
      </span>
      <span className="no-print flex gap-2">
        {page > 1 && (
          <Link href={hrefFor(page - 1)} className={buttonClass("secondary", "sm")}>
            <ChevronLeft className="size-3.5" aria-hidden /> Previous
          </Link>
        )}
        {page < pageCount && (
          <Link href={hrefFor(page + 1)} className={buttonClass("secondary", "sm")}>
            Next <ChevronRight className="size-3.5" aria-hidden />
          </Link>
        )}
      </span>
    </div>
  );
}

/** Tab strip made of links, so the selected tab lives in the URL. */
export function TabLinks({
  tabs,
  current,
}: {
  tabs: { key: string; label: string; href: string; count?: number }[];
  current: string;
}) {
  return (
    <nav className="no-print mb-4 flex flex-wrap gap-1 border-b border-line" aria-label="Views">
      {tabs.map((t) => (
        <Link
          key={t.key}
          href={t.href}
          aria-current={t.key === current ? "page" : undefined}
          className={cn(
            "-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm",
            t.key === current
              ? "border-accent font-medium text-ink"
              : "border-transparent text-ink-2 hover:text-ink",
          )}
        >
          {t.label}
          {t.count != null && (
            <span className="tabular rounded-full bg-wash px-1.5 text-xs text-ink-2">{t.count}</span>
          )}
        </Link>
      ))}
    </nav>
  );
}

// ── Forms ──────────────────────────────────────────────────────────────

export const inputClass =
  "h-9 w-full rounded-md border border-line bg-surface px-2.5 text-sm text-ink placeholder:text-muted";
export const textareaClass =
  "w-full rounded-md border border-line bg-surface px-2.5 py-2 text-sm text-ink placeholder:text-muted";

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <label className={cn("block", className)}>
      <span className="mb-1 block text-xs font-medium text-ink-2">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted">{hint}</span>}
    </label>
  );
}

export function DefinitionList({ items }: { items: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(110px,max-content)_1fr] gap-x-4 gap-y-2 text-sm">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-2">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Read-only notice shown to Viewers in place of an edit form. */
export function ReadOnlyNote() {
  return <p className="text-xs text-muted">You have read-only access. An Admin can make changes.</p>;
}
