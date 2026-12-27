import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import {tourOnly} from "./hosting";

export const cookieName = process.env.SECURE_COOKIE === "true" ? "__Host-zt" : "zt";

export async function api(path: string, init?: RequestInit) {
  if(tourOnly()) return null;
  const hosted = process.env.VERCEL === "1";
  const origin = hosted ? process.env.ZT_API_ORIGIN?.trim() : "http://api:8000";
  const headers = new Headers(init?.headers);
  if(hosted) headers.set("X-ZT-Gateway",process.env.ZT_GATEWAY!.trim());
  return fetch(origin + "/api/" + path, {
    ...init, headers, cache: "no-store", redirect:"error", signal: AbortSignal.timeout(20000)
  }).catch(() => null);
}

type Workspace = {
  email: string;
  workspace: {id: string; name: string};
  events: {id: string; action: string; occurred_at: string; hostname?:string}[];
};

export async function workspace(): Promise<Workspace> {
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) redirect("/login");
  const response = await api("me", {headers: {Authorization: "Bearer " + token}});
  if (!response?.ok) redirect(response?.status === 401 ? "/login?notice=expired" : "/login?notice=offline");
  return response.json();
}
