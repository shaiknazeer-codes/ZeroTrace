import {cookies} from "next/headers";
import "@fontsource-variable/manrope";
import "./globals.css";
export const dynamic = "force-dynamic";

export const metadata = { title: "ZeroTrace | Website security" };

export default async function Layout({ children }: { children: React.ReactNode }) {
  const saved=(await cookies()).get("zt_theme")?.value;
  const theme=saved==="dark" || saved==="light" ? saved : "system";
  return <html lang="en" data-theme={theme}><body>
    {children}
  </body></html>;
}
