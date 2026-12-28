"use server";

import { cookies } from "next/headers";
import { revalidatePath } from "next/cache";
import { api,cookieName } from "../session";

type Note={text:string;refs:string[]};
export type Answer={explanation:Note;remediation:Note[];hypotheses:Note[]};
export async function ask(record:string,question:string,slot:number,consent:boolean):Promise<Answer|string>{
  if(!/^[a-f0-9-]{36}$/.test(record)||consent!==true)return "Choose a record and approve the request.";
  const token=(await cookies()).get(cookieName)?.value;
  if(!token)return "Sign in again.";
  const response=await api("scans/"+record+"/insights",{
    method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
    body:JSON.stringify({kind:slot?"explanation":"summary",slot,question,consent})
  });
  if(response?.ok)return (await response.json()).result;
  if(response?.status===409&&question==="checklist")return "No pending findings or record unavailable.";
  if(response?.status===429)return "Review limit reached. Try again later.";
  if(response && [401,403,404].includes(response.status))return "Check your session and target authorization.";
  return "Copilot could not answer. Check provider availability and quota.";
}

export async function issueDraft(record:string,slot:number):Promise<{title:string;body:string}|null>{
  if(!/^[a-f0-9-]{36}$/.test(record)||!Number.isInteger(slot))return null;
  const token=(await cookies()).get(cookieName)?.value;
  if(!token)return null;
  const res=await api("scans/"+record+"/github-draft",{
    method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
    body:JSON.stringify({slot})
  });
  return res?.ok?res.json():null;
}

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
