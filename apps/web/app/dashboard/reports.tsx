import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import {api,cookieName} from "../session";
import {levels,type Run} from "./model";
import Origin from "./origin";
import ReportButton from "./report-button";

type RecordRow = {id:string;assessment_id:string;hostname:string;generated_at:string;source:Run["source"];ruleset:string};
type Evidence = {title?:string;issue?:string;impact?:string;fix_steps?:string[];verification?:string;ref:string;label:string;rule:string;evidence:string;outcome:string;remediation_status:string;recommendation:string};
type Note = {text:string;refs:string[]};
type Snapshot = {
  priority_ref?:string|null;executive_summary?:string;target:string;report_id:string;assessment_id:string;status:string;coverage_percent:number|null;
  assessment_date:string;generated_at:string;source:Run["source"];ruleset:string;file_sha256:string|null;
  notice:string;provenance:string;total_entries:number;severity_counts:Record<string,number>;
  findings:Record<string,Evidence[]>;other_evidence:Evidence[];
  osv_checked_at:string|null;advisory_guidance:string|null;
  advisories:{next_step?:string;ref:string;status:string;reason:string;references:{reference:string;status:string;aliases:string[]}[]}[];
  ai_limited:boolean;ai_insights:{kind:string;date:string;revision:string;explanation:Note;recommendations:Note[];unverified_hypotheses:Note[]}[];
};
type Params={report?:string;record?:string;notice?:string};
const page="/dashboard/reports";
const panel="min-w-0 rounded-2xl border border-white/10 bg-slate-950/40 p-5 md:p-6";
const date=(d:string)=>new Date(d).toUTCString();

async function headers() {
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) redirect("/login");
  return {Authorization:"Bearer "+token};
}

async function create(form:FormData) {
  "use server";
  const id=String(form.get("assessment"));
  if(!/^[a-f0-9-]{36}$/.test(id)) redirect(page);
  const res=await api("scans/"+id+"/reports",{method:"POST",headers:await headers()});
  if(res?.status===401) redirect("/login");
  if(!res?.ok) redirect(page+"?notice="+(res?.status||503));
  redirect(page+"?report="+(await res.json()).id);
}

function Notes({items}:{items:Note[]}) {
  return items.map((n,i)=><p className="mt-2 break-words text-sm leading-6" key={i}>{n.text}
    <span className="ml-2 text-teal-200">[{n.refs.join(", ")}]</span></p>);
}

function Preview({doc}:{doc:Snapshot}) {
  return <article className={panel}>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <Origin source={doc.source}/>
      <div className="flex gap-2">
        {["pdf","json"].map(fmt=><a key={fmt} href={"/reports/"+doc.report_id+"/"+fmt} download
          className="rounded-lg border border-teal-200/40 px-3 py-2 text-sm text-teal-200 hover:bg-teal-200/10">↓ {fmt.toUpperCase()}</a>)}
      </div>
    </div>
    <h2 className="mt-6 break-all text-2xl font-semibold">{doc.target}</h2>
    <p className="mt-2 text-sm leading-6 text-slate-300">{doc.provenance} {doc.notice}</p>
    {doc.executive_summary && <section className="mt-5 rounded-xl border border-teal-300/20 bg-teal-300/5 p-4">
      <h3 className="font-semibold text-teal-200">Executive summary</h3>
      <p className="mt-2 text-sm leading-6">{doc.executive_summary}</p>
    </section>}
    <dl className="my-5 grid gap-4 rounded-xl bg-white/5 p-4 text-sm sm:grid-cols-2">
      {Object.entries({"Assessment recorded":date(doc.assessment_date),"Report created":date(doc.generated_at),
        "Coverage":doc.coverage_percent===null?"Not assessed":doc.coverage_percent+"%",
        "Source record":doc.ruleset+" · "+doc.status+" · "+doc.total_entries+" entries"}).map(([k,v])=>
          <div key={k}><dt className="mb-1 text-xs text-slate-400">{k}</dt><dd>{v}</dd></div>)}
    </dl>
    <details className="mb-6 break-all text-xs leading-6 text-slate-400">
      <summary>Report identifiers</summary><p>Assessment · {doc.assessment_id}</p><p>Report · {doc.report_id}</p>
      {doc.file_sha256 && <p>File SHA-256 · {doc.file_sha256}</p>}
    </details>
    <h3 className="text-lg font-semibold">Findings by severity</h3>
    <div className="my-4 grid grid-cols-3 gap-2 sm:grid-cols-5">
      {levels.map((level,i)=><div key={level} className="rounded-lg bg-white/5 p-2 text-center">
        <strong style={{color:["var(--severity-0)","var(--severity-1)","var(--severity-2)","var(--severity-3)","var(--severity-4)"][i]}} className="block text-xl">{doc.severity_counts[level]}</strong>
        <span className="text-xs capitalize">{level}</span>
      </div>)}
    </div>
    {levels.map((level,index)=>doc.findings[level].map(c=><details key={c.ref}
      open={doc.priority_ref===c.ref}
      className="break-words border-t border-white/10 py-4 text-sm leading-6">
      <summary className="font-semibold"><span className="mr-2 capitalize" style={{color:"var(--severity-"+index+")"}}>{c.ref} &middot; {level}</span>{c.title||c.label}</summary>
      <div className="my-3 rounded-lg bg-white/5 p-3 text-slate-300">
        <p>Evidence &middot; {c.rule} &middot; {c.evidence}</p>
        {doc.source==="import" && c.title && c.title!==c.label && <p>Imported title &middot; {c.label}</p>}
        <p className="capitalize">Status &middot; {c.remediation_status.replaceAll("_"," ")}</p>
      </div>
      {c.issue && <><h4 className="font-semibold text-teal-200">What this means</h4><p>{c.issue}</p></>}
      {c.impact && <><h4 className="mt-3 font-semibold text-teal-200">Why it matters</h4><p>{c.impact}</p></>}
      <h4 className="mt-3 font-semibold text-teal-200">How to fix it</h4>
      {c.fix_steps ? <ol className="list-decimal space-y-1 pl-5">{c.fix_steps.map((step,n)=><li key={n}>{step}</li>)}</ol>:<p>{c.recommendation}</p>}
      {c.verification && <><h4 className="mt-3 font-semibold text-teal-200">How to verify the fix</h4><p>{c.verification}</p></>}
    </details>))}
    {!!doc.other_evidence.length && <details className="my-5">
      <summary>Other evidence ({doc.other_evidence.length})</summary>
      {doc.other_evidence.map(c=><p key={c.ref} className="mt-3 break-all text-sm text-slate-300">{c.ref} · {c.label} · {c.outcome} · {c.evidence}</p>)}
    </details>}
    <h3 className="mt-6 font-semibold">Dependency advisories</h3>
    <p className="my-2 text-sm text-slate-300">{doc.osv_checked_at?"OSV · "+date(doc.osv_checked_at)+" · "+doc.advisory_guidance:"No saved advisory review."}</p>
    {doc.advisories.map(a=><details className="my-3 text-sm" key={a.ref}>
      <summary>{a.ref} · {a.status.replaceAll("_"," ")} · {a.references.length} references</summary>
      <p>{a.reason}</p>
      {a.next_step && <p className="my-2 leading-6"><strong>Next step</strong> &middot; {a.next_step}</p>}
      {a.references.map((r,i)=><p className="mt-2 break-all text-sky-200" key={i}>{r.status} · {r.reference} {r.aliases.join(", ")}</p>)}
    </details>)}
    <h3 className="mt-6 font-semibold">AI insights · Unverified</h3>
    {!doc.ai_insights.length && <p className="mt-2 text-sm text-slate-400">No saved AI insights.</p>}
    {doc.ai_limited && <p>Showing 20 saved insights. Additional entries omitted.</p>}
    {doc.ai_insights.map((entry,i)=><section className="my-3 rounded-xl bg-white/5 p-4" key={i}>
      <p className="text-xs text-slate-400">{entry.kind} · {date(entry.date)} · {entry.revision}</p>
      <Notes items={[entry.explanation]}/>
      <h4 className="mt-4 text-sm font-semibold">AI suggestions</h4><Notes items={entry.recommendations}/>
      {!!entry.unverified_hypotheses.length && <aside className="mt-4 border-l-2 border-amber-200 pl-3 text-amber-100">
        <h4>Unverified AI hypotheses</h4><Notes items={entry.unverified_hypotheses}/>
      </aside>}
    </section>)}
  </article>;
}

export default async function Reports({params}:{params:Params}) {
  const options={headers:await headers()};
  const [records,history,sites]=await Promise.all(["scans","reports","targets"].map(p=>api(p,options)));
  if(!records?.ok||!history?.ok||!sites?.ok) return <p role="alert">Report data unavailable. Refresh to retry.</p>;
  const targets:{id:string;status:string;grant_id:string}[]=await sites.json();
  const runs:(Run & {grant_id:string})[]=(await records.json());
  if(params.record && !runs.some(row=>row.id===params.record) && /^[a-f0-9-]{36}$/.test(params.record)){
    const requested=await api("scans/"+params.record,options);
    if(requested?.ok){
      const row=await requested.json();
      if(["completed","partial"].includes(row.status) && row.checks.length) runs.unshift(row);
    }
  }
  const eligible=runs.filter(r=>["completed","partial"].includes(r.status)&&targets.some(t=>
    t.id===r.target_id && t.status==="authorized" && t.grant_id===r.grant_id));
  if(params.record && !eligible.some(row=>row.id===params.record)) return <p role="alert">Selected evidence is unavailable or its authorization expired.</p>;
  const reports:RecordRow[]=await history.json();
  const selected=params.report||reports.find(r=>!params.record || r.assessment_id===params.record)?.id;
  const preview=selected && /^[0-9a-f-]{36}$/.test(selected)?await api("reports/"+selected,options):null;
  return <div className="space-y-5 pb-16">
    <section className={panel}>
      <h2 className="text-xl font-semibold">Private assessment reports</h2>
      <p className="my-3 text-sm leading-6 text-slate-300">Save the current evidence, remediation decisions and available insights as PDF and JSON. Only records with an active original grant are eligible. Live automated scanning is not implemented.</p>
      {eligible.length?<form action={create} className="flex flex-wrap gap-3">
        <select className="control min-w-0 flex-1 basis-60" name="assessment" aria-label="Assessment to export" defaultValue={params.record}>
          {eligible.map(r=><option value={r.id} key={r.id}>{r.hostname} · {r.ruleset} · {date(r.created_at)} · {r.id.slice(0,6)}</option>)}
        </select><ReportButton/>
      </form>:<a className="text-teal-200" href="/dashboard/assessments">No eligible records. View assessments →</a>}
      {params.notice && <p role="alert" className="mt-3 text-amber-200">{params.notice==="429"?"Hourly report limit reached.":params.notice==="413"?"Report exceeds size or rendering limits.":"Report unavailable. Check the original grant and try again."}</p>}
    </section>
    <div className="grid items-start gap-5 lg:grid-cols-[17rem_minmax(0,1fr)]">
      <aside className={panel}>
        <h2 className="mb-4 font-semibold">Report history</h2>
        {reports.length===0 && <p className="text-sm text-slate-400">No accessible reports yet.</p>}
        <nav aria-label="Report history" className="grid max-h-72 gap-2 overflow-auto lg:max-h-[65vh]">
          {reports.map(r=><a key={r.id} href={page+"?report="+r.id} aria-current={selected===r.id?"page":undefined}
            className={"min-w-0 rounded-xl border p-3 text-sm "+(selected===r.id?"border-teal-300/50 bg-teal-300/10":"border-white/10 hover:bg-white/5")}>
            <Origin source={r.source}/><p className="my-2 break-all">{r.hostname}</p>
            <span className="text-xs text-slate-400">{date(r.generated_at)} · {r.id.slice(0,6)}</span>
          </a>)}
        </nav>
      </aside>
      {preview?.ok?<Preview doc={await preview.json()}/>:<p className={panel}>{selected?"Report unavailable for this workspace or grant.":"Create a report to preview and download both formats."}</p>}
    </div>
  </div>;
}
