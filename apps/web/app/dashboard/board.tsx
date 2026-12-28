"use client";

import {useState,useTransition} from "react";
import {compare,compatible,findings,levels,origins,states,status,type Run,type Check} from "./model";
import {remediate,upload} from "./updates";
import Origin from "./origin";
import Refresh from "./refresh";
import Health from "./health";

type Target={id:string;hostname:string};
const panel="rounded-2xl border border-white/10 bg-slate-950/35 p-5 sm:p-6";
const colors=["var(--severity-0)","var(--severity-1)","var(--severity-2)","var(--severity-3)","var(--severity-4)"];
const tabs=["Findings","History","Compare","Inventory"];
const date=(r:Run)=>new Date(r.created_at).toISOString().slice(0,19).replace("T"," ")+" UTC";
const name=(r:Run)=>date(r)+" · "+r.hostname+" · "+r.ruleset+" · "+r.id.slice(0,6);
const summary=(c?:Check)=>c ? [c.category?.cwe,c.category?.name,c.category?.basis,c.outcome,c.severity,c.evidence].filter(Boolean).join(" · ") : "Not recorded";

function ImportForm({targets}:{targets:Target[]}) {
  const [message,setMessage]=useState("");
  const [pending,start]=useTransition();
  return <details className={panel}>
    <summary className="cursor-pointer font-medium text-teal-200">Import a security report or dependency inventory</summary>
    <p className="my-4 text-sm text-slate-300">ZeroTrace v1 or flat CycloneDX 1.5 / 1.6 JSON · 256 KiB · 200 entries maximum. Remove secrets before uploading. Files are processed locally.</p>
    <p className="mb-3 text-sm text-slate-300">For SQL injection or XSS, include CWE-89 or CWE-79 in the optional cwe field. Replace the examples with your own reported findings.</p>
    <div className="mb-4 flex flex-wrap gap-5 text-sm text-teal-300">
      <a href="/report.example.json" download>Download report template ↓</a>
      <a href="/inventory.example.json" download>Download inventory template ↓</a>
    </div>
    {!targets.length ? <a href="/dashboard/targets" className="underline">Verify and authorize a target first</a> :
    <form className="flex flex-wrap items-end gap-3" onSubmit={event=>{
      event.preventDefault();
      const form=event.currentTarget;
      const data=new FormData(form);
      setMessage("");
      start(async()=>{
        try {
          const error=await upload(data);
          if (!error) form.reset();
          setMessage(error || "Imported. Open History to review the full record.");
        } catch {setMessage("Upload failed. Check the file size and retry.");}
      });
    }}>
      <label className="min-w-0 flex-1 basis-48">Target<select name="target" className="control mt-2 w-full">
        {targets.map(t=><option key={t.id} value={t.id}>{t.hostname}</option>)}
      </select></label>
      <label className="min-w-0 flex-1 basis-60">JSON file<input className="control mt-2 w-full file:mr-3 file:text-teal-200" type="file" name="document" required accept=".json,application/json"
        onChange={e=>e.target.setCustomValidity((e.target.files?.[0]?.size||0)>262144 ? "Choose a file up to 256 KiB." : "")}/></label>
      <button disabled={pending} className="rounded-xl bg-teal-300 px-5 py-3 text-sm font-semibold text-slate-950">{pending?"Checking…":"Import JSON"}</button>
    </form>}
    <p role="status" className="mt-2 text-sm text-slate-300">{message}</p>
  </details>;
}

function Provenance({run}:{run:Run}) {
  return <div className="mt-3 grid gap-1 break-all text-xs leading-5 text-slate-400">
    <p>{run.hostname} · {date(run)} · {run.ruleset}</p>
    <p>Record {run.id} · Member {run.actor}</p>
    {run.file_sha256 && <p>File SHA-256 · <code>{run.file_sha256}</code></p>}
    <a className="block text-teal-200" href={"/dashboard/reports?record="+run.id}>Create report →</a>
    <a className="text-teal-200" href={"/dashboard/"+(run.ruleset.startsWith("cyclonedx-")?"dependencies":"insights")+"?record="+run.id}>
      {run.ruleset.startsWith("cyclonedx-")?"Review dependency advisories":"View AI insights"} →
    </a>
  </div>;
}

import GithubDraft from "./github";
function Finding({run,c}:{run:Run;c:Check}) {
  const [pending,start]=useTransition();
  const [error,setError]=useState("");
  const current=status(run,c);
  return <details className="border-t border-white/10 py-4">
    <summary className="cursor-pointer">
      <span className="mr-3 inline-block min-w-16 text-sm font-medium capitalize" style={{color:colors[levels.indexOf(c.severity||"")]}}>{c.severity}</span>
      <span className="break-words font-medium">{c.label}</span>
      {c.category && <span className="ml-2 inline-block rounded-md border border-teal-300/35 px-2 py-1 text-xs text-teal-200">{c.category.cwe}</span>}
      <span className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-300">
        <Origin source={run.source}/><span className="break-all">{run.hostname}</span>{date(run)}
        <span className="ml-auto rounded-full border border-white/20 px-3 py-1">{states[current as keyof typeof states]}</span>
      </span>
    </summary>
    <div className="mt-4 rounded-xl bg-black/25 p-4">
      <p className="break-words text-sm">{c.rule} · {c.evidence}</p>
      {c.category && <div className="my-4 border-l-2 border-teal-400/60 pl-4 text-sm leading-6">
        <h3 className="font-semibold">{c.category.name}</h3>
        <p className="text-slate-300">{c.category.basis==="declared"?"CWE supplied by the importer":"Matched by report title"}. ZeroTrace has not independently verified this finding.</p>
        <p className="mt-2">{c.category.cwe==="CWE-89"
          ?"Confirm the query in the original report. Bind input as parameters and check that database access stays within user permissions."
          :"Check where the reported text is rendered. Use framework escaping or textContent. Sanitize rich HTML and confirm plain text stays inert."}</p>
      </div>}
      <Provenance run={run}/>
      {run.source!=="fixture"&&<GithubDraft record={run.id} slot={run.checks.indexOf(c)+1}/>}
      <label className="mt-4 flex flex-wrap items-center gap-3 text-sm">Remediation
        <select className="control" disabled={pending} value={current} onChange={e=>{
          const value=e.target.value;
          start(async()=>{try {setError(await remediate(run.id,c.rule,value));} catch {setError("Update failed.");}});
        }}>{Object.entries(states).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select>
        {pending && "Saving…"}
      </label>
      {error && <p role="alert">{error}</p>}
    </div>
  </details>;
}

function Comparison({runs}:{runs:Run[]}) {
  const [recent,setRecent]=useState("");
  const [prior,setPrior]=useState("");
  const choices=runs.filter((a,i)=>runs.slice(i+1).some(b=>compatible(a,b)));
  const after=choices.find(r=>r.id===recent)||choices[0];
  if (!after) return <p>Choose a target with two records from the same source and ruleset to compare.</p>;
  const earlier=runs.slice(runs.indexOf(after)+1).filter(r=>compatible(after,r));
  const before=earlier.find(r=>r.id===prior)||earlier[0];
  const rows=compare(before,after);
  return <div className="space-y-5">
    <Origin source={after.source}/>
    <div className="grid gap-4 md:grid-cols-2">
      <label className="min-w-0">Newer record<select className="control mt-2 w-full" value={after.id} onChange={e=>setRecent(e.target.value)}>
        {choices.map(r=><option key={r.id} value={r.id}>{name(r)}</option>)}
      </select></label>
      <label className="min-w-0">Earlier record<select className="control mt-2 w-full" value={before.id} onChange={e=>setPrior(e.target.value)}>
        {earlier.map(r=><option key={r.id} value={r.id}>{name(r)}</option>)}
      </select></label>
    </div>
    <p className="text-sm text-slate-300">{rows.filter(r=>r.change!=="Same").length} differences · Missing entries do not establish remediation.</p>
    {rows.map(({a,b,rule,change})=><div key={rule} className="break-words border-t border-white/10 pt-4 text-sm">
      <p><span className="mr-3 text-teal-300">{change}</span>{b?.label||a?.label} · {rule}</p>
      <p className="mt-2 text-slate-400">Earlier · {summary(a)}</p>
      <p>Newer · {summary(b)}</p>
    </div>)}
  </div>;
}

export default function Board({runs,targets}:{runs:Run[];targets:Target[]}) {
  const [tab,setTab]=useState("Findings");
  const [source,setSource]=useState("");
  const [host,setHost]=useState("");
  const [severity,setSeverity]=useState("");
  const [cwe,setCwe]=useState("");
  const [workflow,setWorkflow]=useState("");
  const [query,setQuery]=useState("");
  const [limit,setLimit]=useState(25);
  const scope=runs.filter(r=>(!source||r.source===source)&&(!host||r.hostname===host));
  const all=findings(scope);
  const shown=findings(scope,severity,workflow,query,cwe);
  const inventory=scope.filter(r=>r.ruleset.startsWith("cyclonedx-"));
  const open=all.filter(({run,c})=>["open","in_progress"].includes(status(run,c))).length;
  const counts=levels.map(l=>all.filter(({c})=>c.severity===l).length);
  return <div className="mb-8 space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex max-w-full flex-wrap gap-2">
        <select aria-label="Target filter" className="control max-w-full" value={host} onChange={e=>setHost(e.target.value)}>
          <option value="">All targets</option>{[...new Set(runs.map(r=>r.hostname))].map(h=><option key={h}>{h}</option>)}
        </select>
        <select aria-label="Source filter" className="control" value={source} onChange={e=>setSource(e.target.value)}>
          <option value="">All sources</option>{Object.entries(origins).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      <a href="/dashboard/assessments" className="text-sm text-teal-200">New owner report or simulation →</a>
    </div>
    <p className="text-sm text-slate-300">Latest 50 workspace records · Counts include repeated observations. No evidence is independently verified by a live assessment.</p>
    <Health key={host+"/"+source} runs={scope}/>
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="grid grid-cols-2 gap-3">
        {[[scope.length,"Records"],[all.length,"Findings"],[open,"Open or in progress"],[inventory.reduce((n,r)=>n+r.checks.length,0),"Inventory entries"]].map(([n,label])=>
          <div className={panel} key={label}><p className="text-3xl font-semibold tabular-nums">{n}</p><p className="mt-2 text-sm text-slate-300">{label}</p></div>)}
      </div>
      <section className={panel}>
        <h2 className="mb-4 font-semibold">Severity distribution</h2>
        {levels.map((l,i)=><div key={l} className="my-2 grid grid-cols-[4.5rem_1fr_3rem] items-center gap-3 text-sm capitalize">
          {l}<div className="h-2 overflow-hidden rounded-full bg-white/10"><div className="h-full rounded-full" style={{background:colors[i],width:100*counts[i]/(all.length||1)+"%"}}/></div>
          <span className="text-right tabular-nums">{counts[i]}</span>
        </div>)}
      </section>
    </div>
    <ImportForm targets={targets}/>
    <section className={panel}>
      <div className="mb-5 flex flex-wrap gap-3">
        {tabs.map(t=><button key={t} aria-pressed={tab===t} onClick={()=>setTab(t)}
          className={"rounded-lg px-3 py-2 text-sm "+(tab===t?"bg-teal-300/15 text-teal-200":"text-slate-300 hover:bg-white/10")}>{t}</button>)}
        {runs.some(r=>["queued","running"].includes(r.status)) && <Refresh/>}
      </div>
      {tab==="Findings" && <>
        <div className="mb-4 flex flex-wrap gap-2">
          <input className="control min-w-0 flex-1 basis-48" aria-label="Search findings" placeholder="Search title, CWE or host" value={query} onChange={e=>setQuery(e.target.value)}/>
          <select className="control max-w-full" aria-label="Weakness category" value={cwe} onChange={e=>setCwe(e.target.value)}>
            <option value="">All categories</option>
            <option value="CWE-89">SQL injection · CWE-89</option>
            <option value="CWE-79">XSS · CWE-79</option>
          </select>
          <select className="control capitalize" aria-label="Severity" value={severity} onChange={e=>setSeverity(e.target.value)}>
            <option value="">All severities</option>{levels.map(l=><option key={l}>{l}</option>)}
          </select>
          <select className="control" aria-label="Remediation" value={workflow} onChange={e=>setWorkflow(e.target.value)}>
            <option value="">All statuses</option>{Object.entries(states).map(([k,v])=><option key={k} value={k}>{v}</option>)}
          </select>
        </div>
        <p className="mb-3 text-xs text-slate-400">{shown.length} matching findings · Status changes apply to this record only.</p>
        {shown.slice(0,limit).map(({run,c})=><Finding key={run.id+"/"+c.rule} run={run} c={c}/>)}
        {shown.length>limit && <button className="text-teal-200" onClick={()=>setLimit(limit+25)}>Show more</button>}
      </>}
      {tab==="Compare" && <Comparison runs={scope}/>}
      {(tab==="History" || tab==="Inventory") && <>
        {!(tab==="Inventory"?inventory:scope).length && <p>No matching records.</p>}
        {(tab==="Inventory"?inventory:scope).map(r=><details key={r.id} className="border-t border-white/10 py-4">
          <summary className="cursor-pointer break-all"><Origin source={r.source}/> {r.hostname} · {date(r)} · {r.status} · {r.checks.length} entries</summary>
          <Provenance run={r}/>
          {r.coverage!==null && <p className="mt-3 text-sm">Coverage {r.coverage}%</p>}
          {r.checks.map(c=><p key={c.rule} className="mt-3 break-words text-sm">{c.label} · <span className="text-slate-300">{summary(c)}</span></p>)}
        </details>)}
      </>}
    </section>
  </div>;
}
