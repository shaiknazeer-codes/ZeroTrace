import {cookies} from "next/headers";
import {api,cookieName} from "../../session";

export async function GET(_:Request,{params}:{params:Promise<{id:string}>}){
  const {id}=await params;
  const headers={"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff",
    "Content-Security-Policy":"default-src 'none'; sandbox"};
  if(!/^[a-f0-9-]{36}$/.test(id)) return new Response(null,{status:404,headers});
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) return new Response(null,{status:401,headers});
  const response=await api("monitor/"+id+"/report",{headers:{Authorization:"Bearer "+token}});
  if(!response?.ok) return new Response(null,{status:response?.status||503,headers});
  return new Response(response.body,{headers:{...headers,"Content-Type":"application/json",
    "Content-Disposition":'attachment; filename="availability-'+id+'.json"'}});
}
