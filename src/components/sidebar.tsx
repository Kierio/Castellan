"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  BellRing,
  Bug,
  ClipboardCheck,
  FileText,
  LayoutDashboard,
  Library,
  LifeBuoy,
  ListChecks,
  Scale,
  Server,
  Settings,
  ShieldCheck,
  Siren,
  Users,
  type LucideIcon,
} from "lucide-react";
import { cn } from "@/lib/cn";

export type NavCounts = { alerts: number; breached: number; tasks: number; incidents: number };

type Item = { href: string; label: string; icon: LucideIcon; count?: keyof NavCounts };

const GROUPS: { label: string; items: Item[] }[] = [
  {
    label: "Overview",
    items: [
      { href: "/", label: "Dashboard", icon: LayoutDashboard },
      { href: "/cover", label: "Cover", icon: LifeBuoy },
    ],
  },
  {
    label: "Operate",
    items: [
      { href: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, count: "breached" },
      { href: "/alerts", label: "Alerts", icon: BellRing, count: "alerts" },
      { href: "/incidents", label: "Incidents", icon: Siren, count: "incidents" },
      { href: "/assets", label: "Assets", icon: Server },
      { href: "/identity", label: "Identity", icon: Users },
    ],
  },
  {
    label: "Govern",
    items: [
      { href: "/risks", label: "Risks", icon: Scale },
      { href: "/tasks", label: "Tasks", icon: ListChecks, count: "tasks" },
      { href: "/compliance", label: "Compliance", icon: ClipboardCheck },
      { href: "/registers", label: "Registers", icon: Library },
      { href: "/reports", label: "Reports", icon: FileText },
    ],
  },
  { label: "Admin", items: [{ href: "/settings", label: "Settings", icon: Settings }] },
];

const COUNT_HINT: Record<keyof NavCounts, string> = {
  alerts: "new",
  breached: "past SLA",
  tasks: "overdue",
  incidents: "open",
};

export function Sidebar({ counts, footer }: { counts: NavCounts; footer: React.ReactNode }) {
  const pathname = usePathname();
  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);

  return (
    <aside className="no-print flex flex-col border-b border-line bg-surface md:sticky md:top-0 md:h-screen md:border-b-0 md:border-r">
      <Link href="/" className="flex items-center gap-2 px-4 py-4">
        <ShieldCheck className="size-5 text-accent" aria-hidden />
        <span className="text-sm font-semibold tracking-tight">SecAnalyst</span>
      </Link>

      <nav
        aria-label="Main"
        className="flex gap-1 overflow-x-auto px-2 pb-2 md:block md:flex-1 md:overflow-y-auto md:pb-4"
      >
        {GROUPS.map((group) => (
          <div key={group.label} className="flex gap-1 md:mb-4 md:block">
            <p className="hidden px-2 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted md:block">
              {group.label}
            </p>
            {group.items.map((item) => {
              const active = isActive(item.href);
              const n = item.count ? counts[item.count] : 0;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "flex shrink-0 items-center gap-2 rounded-md px-2 py-1.5 text-sm",
                    active
                      ? "bg-accent-wash font-medium text-ink"
                      : "text-ink-2 hover:bg-wash hover:text-ink",
                  )}
                >
                  <item.icon className="size-4 shrink-0" aria-hidden />
                  <span className="md:flex-1">{item.label}</span>
                  {item.count && n > 0 && (
                    <span
                      className="tabular rounded-full bg-wash px-1.5 text-xs text-ink"
                      title={`${n} ${COUNT_HINT[item.count]}`}
                    >
                      {n}
                      <span className="sr-only"> {COUNT_HINT[item.count]}</span>
                    </span>
                  )}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="hidden border-t border-line p-3 md:block">{footer}</div>
    </aside>
  );
}
