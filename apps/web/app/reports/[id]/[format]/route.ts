import {cookies} from "next/headers";
import {api,cookieName} from "../../../session";

export async function GET(_:Request,{params}:{params:Promise<{id:string;format:string}>}) {
  const {id,format}=await params;
  const headers={
    "Cache-Control":"private, no-store",
    "X-Content-Type-Options":"nosniff",
    "Content-Security-Policy":"default-src 'none'; sandbox",
    "Referrer-Policy":"no-referrer"
  };
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(id) ||
      !["pdf","json"].includes(format)) return new Response(null,{status:404,headers});
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) return new Response(null,{status:401,headers});
  const res=await api("reports/"+id+"/download/"+format,{headers:{Authorization:"Bearer "+token}});
  if (!res?.ok) return new Response("Report unavailable",{status:res?.status||503,headers});
  return new Response(res.body,{headers:{...headers,
    "Content-Type":"application/"+format,
    "Content-Disposition":'attachment; filename="zerotrace-'+id+'.'+format+'"'
  }});
}
