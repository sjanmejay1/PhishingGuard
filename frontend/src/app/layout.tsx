import type { Metadata, Viewport } from "next";
import { Atkinson_Hyperlegible_Mono, Atkinson_Hyperlegible_Next } from "next/font/google";
import "./globals.css";

// Atkinson Hyperlegible was designed to keep confusable characters apart (l / I / 1, 0 / O) —
// exactly what matters when reading look-alike domains. Fonts are self-hosted at build time.
const sans = Atkinson_Hyperlegible_Next({
  variable: "--font-sans",
  subsets: ["latin", "latin-ext"],
  display: "swap",
  adjustFontFallback: false,
});

const mono = Atkinson_Hyperlegible_Mono({
  variable: "--font-mono",
  subsets: ["latin", "latin-ext"],
  display: "swap",
  adjustFontFallback: false,
});

export const metadata: Metadata = {
  title: "Phishing Email Analyzer",
  description: "Check a suspicious email: headers, SPF/DKIM/DMARC, links, attachments and threat intelligence.",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export const viewport: Viewport = {
  themeColor: "#f3f5f8",
  colorScheme: "light",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body>{children}</body>
    </html>
  );
}
