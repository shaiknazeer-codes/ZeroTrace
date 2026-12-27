import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import {api,cookieName} from "../session";
import Origin from "./origin";
import type {Run} from "./model";
import GenerateButton from "./generate-button";

type Params={record?:string;notice?:string};
type Note={text:string;refs:string[]};
type Advice={explanation:Note;remediation:Note[];hypotheses:Note[]};
type Match="confirmed"|"uncertain"|"unknown"|"no_match";
type Item={ref:string;status:Match;reason:string;advisories:{id:string;status:Match;aliases:string[]}[]};
type Entry={slot:number;kind:string;created_at:string;provider:string;revision:string;result:Advice|{items:Item[]}};
const labels={confirmed:"Confirmed match",uncertain:"Uncertain",unknown:"Unknown",no_match:"No match returned"};
const tones={confirmed:"text-rose-300",uncertain:"text-amber-200",unknown:"text-slate-400",no_match:"text-sky-200"};
const panel="min-w-0 rounded-2xl border border-white/10 bg-slate-950/40 p-5 md:p-7";
const date=(stamp:string)=>new Date(stamp).toUTCString();
const path=(dependencies:boolean)=>dependencies?"/dashboard/dependencies":"/dashboard/insights";

async function headers(){
  const token=(await cookies()).get(cookieName)?.value;
  if(!token) redirect("/login");
  return {Authorization:"Bearer "+token};
}

const notices:Record<string,string>={
  "201":"Review saved.",
  "403":"The original grant is inactive. Check this record in Targets.",
  "404":"This assessment is no longer available.",
  "409":"Choose a completed assessment with evidence.",
  "422":"Choose a valid observation for this review.",
  "429":"ZeroTrace hourly review limit reached. Try again later.",
  configuration:"AI is disabled or its settings are incomplete. Check the server configuration.",
  credentials:"The AI provider rejected the API key. Replace it in the private server settings and recreate the API container.",
  permission:"The AI provider denied access. Check project, model and API key permissions.",
  quota:"AI quota or spending limit reached. Check the provider project's billing and usage limits before retrying.",
  throttle:"The AI provider is rate limiting requests. Wait before retrying.",
  model:"The model or endpoint is unavailable. Check the model name and project access.",
  request:"The AI provider rejected the request. Check model and endpoint compatibility.",
  schema:"The model rejected structured output. Check its JSON schema support.",
  output:"The response failed safety, format or citation checks. Nothing was saved.",
  network:"Could not connect securely to the provider. Check server connectivity and TLS.",
  timeout:"The provider timed out. Try again later.",
  service:"The provider could not complete this request. Try again later.",
  limits:"The review limit service is unavailable. Try again later."
};

async function generate(form:FormData) {
  "use server";
  const record=String(form.get("record"));
  const dependencies=form.get("mode")==="dependencies";
  const base=path(dependencies);
  if(!/^[a-f0-9-]{36}$/.test(record)||form.get("ack")!=="on") redirect(base);
  const slot=Number(form.get("slot")||0);
  const kind=dependencies?"dependencies":slot?"explanation":"summary";
  const response=await api("scans/"+record+"/insights",{
    method:"POST",headers:{...await headers(),"Content-Type":"application/json"},
    body:JSON.stringify({kind,slot})
  });
  if(response?.status===401) redirect("/login?notice=expired");
  const code=response?.headers.get("X-Review-Error");
  const notice=response?.status===503 && code && Object.hasOwn(notices,code)?code:String(response?.status||503);
  redirect(base+"?record="+record+"&notice="+notice);
}

function Notes({notes}:{notes:Note[]}) {
  return <>{notes.map((n,i)=><div className="mt-3 leading-7 text-slate-200" key={i}>
    {n.text} {n.refs.map(ref=><a key={ref} className="mr-1 rounded bg-teal-300/10 px-2 py-1 font-mono text-xs text-teal-200" href={"#"+ref}>{ref}</a>)}
  </div>)}</>;
}

function Commentary({entry,run}:{entry:Entry;run:Run}){
  const answer=entry.result as Advice;
  return <article className={panel}>
    <p className="text-xs text-slate-400">AI generated · {entry.provider} · {entry.revision} · {date(entry.created_at)}</p>
    <h2 className="mt-3 break-words text-xl font-semibold">{entry.slot?"E"+entry.slot+" · "+run.checks[entry.slot-1].label:"Assessment summary"}</h2>
    <Notes notes={[answer.explanation]}/>
    <h3 className="mt-6 font-semibold text-teal-200">Suggested remediation</h3>
    <Notes notes={answer.remediation}/>
    {!!answer.hypotheses.length && <aside className="mt-6 rounded-xl border border-amber-300/20 bg-amber-300/5 p-4">
      <h3 className="font-medium text-amber-200">AI hypotheses · Unverified</h3>
      <Notes notes={answer.hypotheses}/>
    </aside>}
  </article>;
}

function Packages({entry,run}:{entry?:Entry;run:Run}) {
  const items=(entry?.result as {items:Item[]}|undefined)?.items;
  return <section className={panel}>
    <h2 className="text-xl font-semibold">Dependency findings</h2>
    {items && entry && <>
      <p className="my-3 text-xs text-slate-400">OSV · {entry.revision} · {date(entry.created_at)}</p>
      <div className="my-5 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {(Object.keys(labels) as Match[]).map(key=><div key={key} className="rounded-xl bg-white/5 p-4">
          <strong className={"block text-2xl "+tones[key]}>{items.filter(i=>i.status===key).length}</strong>
          <span className="text-xs">{labels[key]}</span>
        </div>)}
      </div>
    </>}
    <p className="my-4 text-sm leading-6 text-slate-300">Confirmation requires a matching ecosystem, package name and explicitly listed affected version. It does not establish exploitability. An empty response cannot establish safety.</p>
    {run.checks.map((c,i)=>{
      const item=items?.[i], p=c.package;
      return <article className="border-t border-white/10 py-4" key={c.rule}>
        <div className="flex flex-wrap justify-between gap-2">
          <span className="break-all font-medium">{c.label}</span>
          {item && <span className={tones[item.status]}>{labels[item.status]}</span>}
        </div>
        <p className="mt-1 break-all text-sm text-slate-400">{p?p.ecosystem+" · "+p.name+" · "+p.version:c.evidence+" · No usable package URL"}</p>
        {item?.reason && <p className="mt-2 text-sm text-amber-200">{item.reason}</p>}
        {item?.advisories.map((a,index)=><div key={index} className="mt-3 flex flex-wrap gap-3 text-sm">
          <a className="break-all text-teal-200 underline" target="_blank" rel="noopener noreferrer" href={"https://osv.dev/vulnerability/"+encodeURIComponent(a.id)}>{a.id} ↗</a>
          <span className={tones[a.status]}>{labels[a.status]}</span>
          <span>{a.aliases.join(", ")}</span>
        </div>)}
      </article>;
    })}
  </section>;
}

export default async function Intelligence({dependencies,params}:{dependencies:boolean;params:Params}) {
  const options={headers:await headers()};
  const response=await api("scans",options);
  if(!response?.ok) return <p role="alert">Records unavailable. Refresh to retry.</p>;
  const runs:Run[]=(await response.json()).filter((r:Run)=>
    ["completed","partial"].includes(r.status)&&r.checks.length&&
    r.ruleset.startsWith("cyclonedx-")===dependencies);
  if(params.record && !runs.some(row=>row.id===params.record) && /^[a-f0-9-]{36}$/.test(params.record)){
    const requested=await api("scans/"+params.record,options);
    if(requested?.ok){
      const row=await requested.json();
      if(["completed","partial"].includes(row.status) && row.checks.length && row.ruleset.startsWith("cyclonedx-")===dependencies) runs.unshift(row);
    }
  }
  const run=params.record?runs.find(r=>r.id===params.record):runs[0];
  if(params.record && !run) return <p role="alert">Selected evidence is unavailable.</p>;
  if(!run) return <div className={panel}>
    <h2 className="text-xl">{dependencies?"No imported inventories":"No assessment records"}</h2>
    <a className="mt-4 inline-block text-teal-200" href={dependencies?"/dashboard":"/dashboard/assessments"}>
      {dependencies?"Import a CycloneDX inventory":"Create an owner report or simulation"} →
    </a>
  </div>;
  const saved=await api("scans/"+run.id+"/insights",options);
  const entries:Entry[]=saved?.ok?await saved.json():[];
  return <div className="space-y-5 pb-16">
    <section className={panel}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-2xl font-semibold">{dependencies?"Advisory review":"AI insights"}</h2><Origin source={run.source}/>
      </div>
      <form action={path(dependencies)} className="my-5 flex flex-wrap gap-3">
        <select key={run.id} aria-label="Review record" name="record" defaultValue={run.id} className="control min-w-0 flex-1 basis-64">
          {runs.map(r=><option key={r.id} value={r.id}>{r.hostname} · {r.ruleset} · {date(r.created_at)} · {r.id.slice(0,6)}</option>)}
        </select>
        <button className="control">View record</button>
      </form>
      <p className="break-all text-sm text-slate-400">Selected · {run.hostname} · {date(run.created_at)} · {run.id.slice(0,6)}</p>
      <form action={generate} key={run.id} className="mt-5 space-y-4 border-t border-white/10 pt-5">
        <input type="hidden" name="record" value={run.id}/>
        <input type="hidden" name="mode" value={dependencies?"dependencies":"insights"}/>
        {!dependencies && <select aria-label="Insight type" className="control w-full" name="slot">
          <option value="0">Plain-English summary</option>
          {run.checks.map((c,i)=>c.outcome==="observed" && <option key={c.rule} value={i+1}>Explain E{i+1} · {c.label}</option>)}
        </select>}
        <label className="block text-sm leading-6 text-slate-200">
          <input type="checkbox" required name="ack" className="mr-2 accent-teal-300"/>
          {dependencies?"I approve sending eligible package ecosystems, names and versions to OSV. These may include private package names.":"I approve sending source type, local reference numbers, predefined categories, outcomes and severities to the configured AI provider."}
        </label>
        <GenerateButton dependencies={dependencies}/>
      </form>
      {params.notice && <p role="status" className="mt-4 text-sm text-teal-100">
        {Object.hasOwn(notices,params.notice)?notices[params.notice]:"Review unavailable. Check the service configuration."}
        {params.notice!=="201" && " Prior results are preserved."}
      </p>}
    </section>
    {!saved?.ok && <p role="alert">Saved reviews unavailable.</p>}
    {dependencies ? <Packages run={run} entry={entries[0]}/> : <>
      <p className="text-sm text-slate-300">AI guidance can be wrong. Check each reference against the original evidence. Imported titles are reduced to broad categories before review.</p>
      {entries.map(entry=><Commentary key={entry.slot} entry={entry} run={run}/>)}
      <section className={panel}><h2 className="mb-4 text-lg font-semibold">Original evidence</h2>
        {run.checks.map((c,i)=><div key={c.rule} id={"E"+(i+1)} className="scroll-mt-8 break-words border-t border-white/10 py-4 target:bg-teal-300/10">
          <span className="mr-2 font-mono text-teal-300">E{i+1}</span>{c.label} · {c.outcome} {c.severity}
          <p className="mt-2 text-sm text-slate-400">{c.evidence}</p>
        </div>)}
      </section>
    </>}
  </div>;
}
