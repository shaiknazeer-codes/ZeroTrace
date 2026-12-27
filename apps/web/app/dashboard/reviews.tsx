import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import {api,cookieName} from "../session";
import {levels} from "./model";
import {CalendarClock, ShieldAlert} from "lucide-react";

type Certificate={status:"expired"|"urgent"|"renew"|"current"|"unknown";observed:string|null;expires:string|null};
type Evidence={family:"owner"|"import"|"inventory";id:string;created:string;checks:number;active:number;unknown:number};
type Review={created_at:string;scheduled:boolean;summary:{
  active:Record<string,number>;workflow:Record<string,number>;records:Evidence[];certificate:Certificate;
  dependencies:null|{counts:Record<string,number>;checked:string|null}
}};
type Site={id:string;hostname:string;next:string|null;certificate:Certificate;history:Review[]};
const labels={owner:"Owner observations",import:"Imported report",inventory:"CycloneDX inventory"};
const dates=(s:string)=>new Date(s).toISOString().slice(0,16).replace("T"," ")+" UTC";
const path="/dashboard/reviews";
const messages:Record<string,string>={now:"Review saved.",daily:"Daily reviews enabled. Refresh in one minute for the first result.",stop:"Daily reviews stopped.",limit:"Hourly review limit reached.",error:"Unable to review. Check authorization and service status."};
const status={expired:"Recorded certificate expired",urgent:"Expires within 7 days",renew:"Expires within 30 days",current:"More than 30 days remaining",unknown:"No saved certificate date"};

async function update(form:FormData){
  "use server";
  const id=String(form.get("target"));
  const op=String(form.get("op"));
  if(!/^[a-f0-9-]{36}$/.test(id)||!["now","daily","stop"].includes(op)) redirect(path);
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) redirect("/login");
  const res=await api("reviews/"+id+"/"+op,{method:"POST",headers:{Authorization:"Bearer "+token}});
  redirect(path+"?notice="+(res?.ok?op:res?.status===429?"limit":"error"));
}

function Snapshot({entry}:{entry:Review}){
  const {active,workflow,records,dependencies}=entry.summary;
  return <div className="grid gap-4 mt-4 text-sm">
    {!records.length && <p>No owner observations or imports in this review. <a className="text-teal-200" href="/dashboard/assessments">Enter observations →</a></p>}
    {records.some(r=>r.family!=="inventory") && <>
      <h3 className="font-semibold">Open and in progress</h3>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {levels.map((level,i)=><div key={level} className="rounded-xl bg-white/5 p-3 capitalize">
          <strong className="block text-2xl" style={{color:"var(--severity-"+i+")"}}>{active[level]}</strong>{level}
        </div>)}
      </div>
      <p>{workflow.open} open · {workflow.in_progress} in progress · {workflow.resolved} resolved · {workflow.accepted} accepted</p>
    </>}
    {records.map(r=><div className="border-t border-white/10 pt-4" key={r.id}>
      <h3 className="font-semibold">{labels[r.family]}</h3>
      <p className="mt-1 text-slate-400">{dates(r.created)} · Record {r.id.slice(0,8)}</p>
      {r.family==="inventory" && dependencies ? <>
        <p className="my-2">{r.checks} components · {dependencies.counts.confirmed} confirmed · {dependencies.counts.uncertain} uncertain · {dependencies.counts.no_match} no match · {dependencies.counts.unknown} unknown</p>
        <p>{dependencies.checked?"Saved OSV results from "+dates(dependencies.checked):"No saved advisory lookup. Package risk is unknown."}</p>
      </>:<p className="mt-2">{r.active} active {r.active===1?"finding":"findings"} · {r.unknown} inconclusive · {r.checks} entries</p>}
      <div className="flex gap-5 flex-wrap mt-2 text-teal-200">
        <a href={"/dashboard/"+(r.family==="inventory"?"dependencies":"insights")+"?record="+r.id}>{r.family==="inventory"?"Review advisories":"AI guidance"} →</a>
        <a href={"/dashboard/reports?record="+r.id}>Create PDF or JSON →</a>
      </div>
    </div>)}
  </div>;
}

export default async function Reviews({notice}:{notice?:string}){
  const token=(await cookies()).get(cookieName)?.value;
  const res=await api("reviews",{headers:{Authorization:"Bearer "+token}});
  if(!res?.ok) return <p role="alert">Reviews unavailable. Refresh to retry.</p>;
  const sites:Site[]=await res.json();
  return <div className="grid gap-5 pb-14">
    <p className="max-w-3xl text-slate-300">Review the latest owner observations, imported report and inventory for each active grant. Samples are excluded. Reviews use stored data only and never contact websites, OSV or AI providers.</p>
    {notice && Object.hasOwn(messages,notice) && <p role="status" className="text-teal-200">{messages[notice]}</p>}
    {!sites.length && <a className="text-teal-200" href="/dashboard/targets">Verify and authorize a target →</a>}
    {sites.map(({id,hostname,certificate:c,next,history})=><article key={id} className="rounded-3xl border p-6">
      <h2 className="font-bold text-xl break-all">{hostname}</h2>
      <div className="my-5 p-4 bg-white/5 rounded-xl text-sm">
        <p className={"flex items-center gap-2 font-semibold "+(["urgent","renew","expired"].includes(c.status)?"text-amber-200":"")}>
          <ShieldAlert size={18}/>{status[c.status]}</p>
        {c.expires && c.observed && <p className="my-2 text-slate-300">Expiry {dates(c.expires)} · Observed {dates(c.observed)}. The certificate may have changed.</p>}
        <a href="/dashboard/monitoring" className="text-teal-200">Open monitoring →</a>
      </div>
      <form action={update} className="flex gap-3 flex-wrap items-center text-sm">
        <input type="hidden" name="target" value={id}/>
        <button name="op" value="now" className="bg-teal-300 text-slate-950 px-4 py-3 rounded-xl font-semibold">Review now</button>
        <button name="op" value={next?"stop":"daily"} className="flex gap-2 items-center px-4 py-3 border border-white/20 rounded-xl"><CalendarClock size={16}/>{next?"Stop daily reviews":"Enable daily reviews"}</button>
        <a className="text-teal-200" href={path}>Refresh</a>
      </form>
      {next && <p className="mt-3 text-sm text-slate-300">Next review due {dates(next)} · Every 24 hours while authorized</p>}
      {history.map((entry,i)=><details key={entry.created_at} open={i===0} className="mt-6 border-t border-white/10 pt-4">
        <summary className="text-sm font-semibold">{entry.scheduled?"Scheduled":"Manual"} · {dates(entry.created_at)} · {entry.summary.workflow.open+entry.summary.workflow.in_progress} active</summary>
        <p className="mt-2 text-sm text-slate-400">Certificate at review · {status[entry.summary.certificate.status]}</p>
        <Snapshot entry={entry}/>
      </details>)}
    </article>)}
  </div>;
}