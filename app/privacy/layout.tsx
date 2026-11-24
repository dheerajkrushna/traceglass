import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Traceglass Privacy — Permission-on-click website security review",
  description: "Understand what Traceglass checks, what remains on your device, and why each Chrome extension permission is required.",
};

export default function PrivacyLayout({ children }: { children: React.ReactNode }) {
  return children;
}
