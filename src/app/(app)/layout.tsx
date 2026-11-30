import Link from "next/link";
import { LogOut } from "lucide-react";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { Sidebar } from "@/components/sidebar";
import { Badge, linkClass } from "@/components/ui";
import { setDevRole, signOut } from "@/server/actions/auth";
import { getShellStatus } from "@/server/data/shell";

// Everything inside the app is per-user and read live from the database.
export const dynamic = "force-dynamic";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const { user, counts, cover, demoSources, failingSources } = await getShellStatus();

  const footer = (
    <div className="space-y-2">
      <div className="min-w-0">
        <p className="truncate text-sm font-medium">{user.name}</p>
        <p className="truncate text-xs text-ink-2">{user.email}</p>
      </div>
      <div className="flex items-center justify-between gap-2">
        <Badge tone={user.role === "Admin" ? "accent" : "neutral"}>{user.role}</Badge>
        {!user.isDev && (
          <ActionForm action={signOut} quiet>
            <SubmitButton variant="ghost" size="sm">
              <LogOut className="size-3.5" aria-hidden /> Sign out
            </SubmitButton>
          </ActionForm>
        )}
      </div>
      {user.isDev && (
        <ActionForm action={setDevRole} quiet>
          <input type="hidden" name="role" value={user.role === "Admin" ? "Viewer" : "Admin"} />
          <SubmitButton variant="secondary" size="sm">
            Dev: switch to {user.role === "Admin" ? "Viewer" : "Admin"}
          </SubmitButton>
        </ActionForm>
      )}
    </div>
  );

  return (
    <div className="min-h-screen md:grid md:grid-cols-[224px_minmax(0,1fr)]">
      <Sidebar counts={counts} footer={footer} />
      <div className="min-w-0">
        {(demoSources.length > 0 || failingSources.length > 0 || cover) && (
          <div className="no-print space-y-px text-xs">
            {cover && (
              <p className="bg-accent-wash px-4 py-2 md:px-8">
                <strong className="font-semibold">Cover is on:</strong> {cover.deputy} is covering for the analyst
                {cover.until ? ` until ${cover.until.split("-").reverse().join("/")}` : ""}.{" "}
                <Link href="/cover" className={linkClass}>
                  What to do
                </Link>
              </p>
            )}
            {failingSources.length > 0 && (
              <p className="bg-critical-wash px-4 py-2 md:px-8">
                <strong className="font-semibold">Sync failing:</strong> {failingSources.join(", ")}. Data
                from {failingSources.length === 1 ? "this source" : "these sources"} may be out of date.{" "}
                <Link href="/settings" className={linkClass}>
                  See details
                </Link>
              </p>
            )}
            {demoSources.length > 0 && (
              <p className="bg-warning-wash px-4 py-2 md:px-8">
                <strong className="font-semibold">Demo data:</strong> {demoSources.join(", ")}{" "}
                {demoSources.length === 1 ? "is" : "are"} not connected yet, so{" "}
                {demoSources.length === 1 ? "its" : "their"} figures are samples.{" "}
                <Link href="/settings" className={linkClass}>
                  Connect your tools
                </Link>
              </p>
            )}
          </div>
        )}
        <main className="mx-auto max-w-[1280px] px-4 py-6 md:px-8">{children}</main>
      </div>
    </div>
  );
}
