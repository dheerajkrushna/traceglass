import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Traceglass Test Bench — Controlled localhost security scenarios",
  description: "Verify Traceglass detection and containment with synthetic, localhost-only browser security scenarios.",
};

export default function LabLayout({ children }: { children: React.ReactNode }) {
  return children;
}
