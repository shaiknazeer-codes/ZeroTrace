"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { api, cookieName } from "./session";

export async function authenticate(form: FormData) {
  const path = form.get("mode") === "register" ? "register" : "login";
  const response = await api(path, {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({email: String(form.get("email")).trim(), password: form.get("password")})
  });
  if (!response?.ok) {
    const reason = !response || response.status >= 500 ? "offline" :
      response.status === 429 ? "limit" : "invalid";
    redirect("/login?mode=" + path + "&notice=" + reason);
  }
  if (path === "register") redirect("/login?notice=confirm");
  const data = await response.json();
  (await cookies()).set(cookieName, data.session, {
    httpOnly: true, sameSite: "lax", secure: process.env.SECURE_COOKIE === "true",
    path: "/", maxAge: data.expires_in
  });
  redirect("/dashboard");
}

export async function logout() {
  const jar = await cookies();
  const token = jar.get(cookieName)?.value;
  jar.set(cookieName,"",{path:"/",httpOnly:true,secure:process.env.SECURE_COOKIE==="true",sameSite:"lax",maxAge:0});
  const result = await api("logout", {method: "POST", headers: {Authorization: "Bearer " + token}});
  redirect(result?.ok ? "/login" : "/login?notice=local");
}
