import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "CampusCart — Traceglass deliberately vulnerable practice target",
  description: "Audit a controlled student storefront, compare vulnerable and corrected implementations, and verify browser-side fixes locally.",
};

export default function PlaygroundLayout({ children }: { children: React.ReactNode }) {
  return children;
}
