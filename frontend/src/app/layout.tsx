import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cloud Agent Radar — AWS CloudTrail × OpenTelemetry Governance",
  description: "Read-Only AWS AI Discovery, Agent Classifier, and CloudTrail vs OpenTelemetry Risk Correlator",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="bg-slate-950 text-slate-100 antialiased min-h-screen">
        {children}
      </body>
    </html>
  );
}
