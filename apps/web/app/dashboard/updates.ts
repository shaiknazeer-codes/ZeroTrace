"use server";

import { cookies } from "next/headers";
import { revalidatePath } from "next/cache";
import { api,cookieName } from "../session";

async function send(path:string,body:BodyInit) {
  const token=(await cookies()).get(cookieName)?.value;
  if (!token) return "Sign in again.";
  const response=await api(path,{method:"POST",body,headers:{
    Authorization:"Bearer "+token,"Content-Type":"application/json"
  }});
  if (response?.ok) {
    revalidatePath("/dashboard","layout");
    return "";
  }
  switch(response?.status) {
    case 413: return "Choose a file up to 256 KiB.";
    case 422: return "Check the schema, hostname and field limits. Remove sensitive data and duplicate IDs.";
    case 429: return "Hourly import limit reached.";
    case 409: return "This target is busy. Try again when its job finishes.";
    case 401: return "Session expired. Sign in again.";
    default: return "Unable to save. Check workspace access and target authorization.";
  }
}

export async function upload(form:FormData) {
  const id=String(form.get("target"));
  const file=form.get("document");
  if (!/^[a-f0-9-]{36}$/.test(id) || !(file instanceof File) ||
      !file.name.toLowerCase().endsWith(".json") || !file.size || file.size>262144)
    return "Select a non-empty JSON file up to 256 KiB.";
  return send("targets/"+id+"/imports",await file.arrayBuffer());
}

export async function remediate(id:string,rule:string,status:string) {
  if (!/^[a-f0-9-]{36}$/.test(id)) return "Invalid review.";
  return send("scans/"+id+"/remediation",JSON.stringify({rule,status}));
}
