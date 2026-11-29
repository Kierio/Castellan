import { ShieldCheck } from "lucide-react";
import { notFound } from "next/navigation";
import { buttonClass } from "@/components/ui";
import { one, type SearchParams } from "@/lib/page-types";

const REASONS: Record<string, string> = {
  config: "Sign-in is not configured correctly on the server. Ask the administrator to check the Entra settings.",
  provider: "Microsoft did not complete the sign-in. You may have cancelled it, or your account may not be allowed.",
  state: "This sign-in attempt could not be matched to your browser. Start again from this page.",
  exchange: "Microsoft's response could not be verified. Start again, and tell the administrator if it keeps happening.",
};

const PAGES: Record<string, { title: string; body: string; action: string }> = {
  "signed-out": {
    title: "You are signed out",
    body: "Your session on this app has ended. Close the browser on a shared computer.",
    action: "Sign in again",
  },
  denied: {
    title: "You do not have access",
    body: "Your account signed in successfully but has not been given a role in SecAnalyst. Ask the Security Analyst to assign you the Viewer or Admin role.",
    action: "Try a different account",
  },
  error: { title: "Sign-in did not complete", body: "", action: "Try again" },
};

export const metadata = { title: "Sign in" };

export default async function AuthStatusPage(props: {
  params: Promise<{ status: string }>;
  searchParams: SearchParams;
}) {
  const { status } = await props.params;
  const reason = one((await props.searchParams).reason);
  const page = PAGES[status];
  if (!page) notFound();
  const body = status === "error" ? (REASONS[reason ?? ""] ?? "Something went wrong during sign-in.") : page.body;

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm rounded-lg border border-line bg-surface p-6 text-center">
        <ShieldCheck className="mx-auto size-8 text-accent" aria-hidden />
        <h1 className="mt-3 text-lg font-semibold">{page.title}</h1>
        <p className="mt-2 text-sm text-ink-2">{body}</p>
        {/* A plain link on purpose: sign-in is a route handler that redirects to
            Microsoft, and <Link> would prefetch it, starting sign-in attempts
            nobody asked for. */}
        {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
        <a href="/auth/sign-in" className={`${buttonClass("primary")} mt-5 w-full`}>
          {page.action}
        </a>
      </div>
    </main>
  );
}
