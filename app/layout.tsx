import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  const incoming = await headers();
  const host = incoming.get("x-forwarded-host") ?? incoming.get("host") ?? "localhost:3000";
  const protocol = incoming.get("x-forwarded-proto") ?? (host.startsWith("localhost") ? "http" : "https");
  const image = `${protocol}://${host}/og.png`;
  const title = "Traceglass — Security review for student-built websites";
  const description = "Audit a localhost website, understand browser-side risks, apply concrete fixes, and retest without uploading page data.";
  return {
    title,
    description,
    icons: { icon: "/traceglass-mark.png", shortcut: "/traceglass-mark.png" },
    openGraph: { title, description, images: [{ url: image, width: 1680, height: 945 }] },
    twitter: { card: "summary_large_image", title, description, images: [image] },
  };
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="en"><body>{children}</body></html>;
}
