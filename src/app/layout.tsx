import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "SecAnalyst", template: "%s · SecAnalyst" },
  description: "Security operations workspace",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en-GB" className="h-full antialiased">
      <body className="min-h-full">{children}</body>
    </html>
  );
}
