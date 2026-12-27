import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { api,cookieName } from "../session";
import Refresh from "./refresh";
import { Clock3, ArrowDownToLine, ShieldCheck, Radio } from "lucide-react";

type Check={outcome:string;due_at:string;finished_at:string|null;certificate_until:string|null;http_status:number|null;latency_ms:number|null};
type Site={id:string;hostname:string;enabled:boolean;checks:Check[]};
const page="/dashboard/monitoring";
const messages:Record<string,string>={
  "202":"Check scheduled. You can leave this page.",
  "200":"Pending checks stopped.",
  "403":"Check authorization, monitoring settings and consent.",
  "409":"Checks are pending or your grant expires too soon.",
  "429":"Hourly limit reached. Try again later."
};
const date=(v:string)=>new Date(v).toISOString().slice(0,19).replace("T"," ")+" UTC";
const outcome:Record<string,string>={queued:"Scheduled",blocked:"Proof or policy blocked",inconclusive:"Inconclusive",cancelled:"Cancelled",timeout:"Timed out",tls_error:"TLS failed",unreachable:"Connection failed"};
function label(c:Check){
  if(!c.http_status) return outcome[c.outcome] || "Inconclusive";
  return (c.http_status<300?"Available":c.http_status<400?"Redirect":"HTTP error")+" · "+c.http_status;
}
async function change(form:FormData){
  "use server";
  const id=String(form.get("target"));
  if(!/^[a-f0-9-]{36}$/.test(id)) redirect(page);
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) redirect("/login");
  const stop=form.get("operation")==="stop";
  const res=await api("monitor/"+id+(stop?"/stop":""),{
    method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
    body:stop?undefined:JSON.stringify({hostname:form.get("hostname"),consent:form.has("consent"),repeat:form.has("repeat")})
  });
  redirect(page+"?notice="+(res?.status||503));
}

function SiteCard({site}:{site:Site}){
  const pending=site.checks.filter(c=>c.outcome==="queued");
  const records=site.checks.filter(c=>c.outcome!=="queued");
  const last=records[0];
  const samples=records.filter(c=>c.latency_ms!==null).reverse();
  const peak=Math.max(1,...samples.map(c=>c.latency_ms!));
  return <article className="rounded-3xl border p-6">
    <div className="flex items-center justify-between flex-wrap gap-3">
      <h2 className="text-xl font-bold break-all">{site.hostname}</h2>
      {records.length>0 && <a className="flex items-center gap-2 text-sm text-teal-200" href={"/monitor/"+site.id} download><ArrowDownToLine size={17}/>Download JSON</a>}
    </div>
    <div className="grid gap-3 my-6 lg:grid-cols-3">
      {([[Radio,"Latest check",last?label(last):"No results"],
        [Clock3,"Response time",last?.latency_ms==null?"—":last.latency_ms+" ms"],
        [ShieldCheck,"Certificate expires",last?.certificate_until?date(last.certificate_until):"—"]] as const).map(([Icon,title,value])=>
          <div key={title} className="rounded-xl bg-white/5 p-4">
            <p className="text-sm text-slate-300 flex items-center gap-2"><Icon size={16}/>{title}</p>
            <p className="mt-3 font-semibold">{value}</p>
          </div>)}
    </div>
    <form action={change} className="grid gap-4 text-sm">
      <input type="hidden" name="target" value={site.id}/>
      <input type="hidden" name="hostname" value={site.hostname}/>
      {pending.length?<>
        <p>{pending.length} pending · Next check {date(pending[pending.length-1].due_at)}</p>
        <button className="w-fit rounded-xl border border-rose-300/40 text-rose-200 p-3" name="operation" value="stop">Stop pending checks</button>
      </>:site.enabled?<>
        <label><input name="repeat" type="checkbox"/> Run four checks, 15 minutes apart</label>
        <label><input name="consent" required type="checkbox"/> I authorize the selected HTTPS availability checks on {site.hostname} only.</label>
        <button className="w-fit bg-teal-300 text-slate-950 rounded-xl font-semibold px-5 py-3">Check availability</button>
      </>:<p>Monitoring disabled for this host. An administrator must configure MONITOR_HOST.</p>}
    </form>
    {samples.length>0 && <figure className="mt-7">
      <figcaption className="text-sm text-slate-300">Response times · oldest to newest · peak {peak} ms</figcaption>
      <div className="flex items-end gap-1 h-24 mt-3 border-b border-white/15">
        {samples.map(c=><div key={c.due_at} className="flex-1 rounded-t bg-teal-300 max-w-10"
          title={date(c.due_at)+" · "+c.latency_ms+" ms"} style={{height:Math.max(3,100*c.latency_ms!/peak)+"%"}}/>)}
      </div>
    </figure>}
    {records.length>0 && <details className="mt-6" open>
      <summary className="font-semibold">Check history</summary>
      {records.map(c=><div key={c.due_at} className="flex justify-between gap-3 flex-wrap text-sm border-b border-white/10 py-3">
        <time className="text-slate-300">{date(c.finished_at||c.due_at)}</time>
        <span>{label(c)}</span><span>{c.latency_ms==null?"—":c.latency_ms+" ms"}</span>
      </div>)}
    </details>}
  </article>;
}

export default async function Monitoring({notice}:{notice?:string}){
  const token=(await cookies()).get(cookieName)?.value;
  const res=await api("monitor",{headers:{Authorization:"Bearer "+token}});
  if(!res?.ok) return <p>Monitoring unavailable. Refresh to retry.</p>;
  const sites:Site[]=await res.json();
  const due=sites.some(s=>s.checks.some(c=>c.outcome==="queued" && Date.parse(c.due_at)<=Date.now()+5000));
  return <div className="grid gap-5 pb-12">
    <p className="text-slate-300 max-w-3xl">Each check verifies ownership and sends one HTTPS HEAD request to the home page. Redirects are never followed. Timing includes TLS. These observations describe availability only.</p>
    {notice && <p role="status" className="text-teal-200">{messages[notice]||"Request failed. Check the service and refresh."}</p>}
    <div className="flex gap-4 text-sm"><a className="text-teal-200" href={page}>Refresh results</a><a href="/dashboard/reviews" className="text-teal-200">Certificate alerts and daily reviews &rarr;</a>{due && <Refresh/>}</div>
    {!sites.length && <a href="/dashboard/targets" className="text-teal-200">Verify and authorize a target to begin →</a>}
    {sites.map(site=><SiteCard key={site.id} site={site}/>)}
  </div>
}