import Link from "next/link";
import { buttonClass } from "@/components/ui";

export default function NotFound() {
  return (
    <main className="flex min-h-screen items-center justify-center p-6 text-center">
      <div>
        <h1 className="text-lg font-semibold">Page not found</h1>
        <p className="mt-2 text-sm text-ink-2">That record may have been removed, or the link is wrong.</p>
        <Link href="/" className={`${buttonClass("secondary")} mt-5`}>
          Back to the dashboard
        </Link>
      </div>
    </main>
  );
}
