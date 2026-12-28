"use client";
import {useState} from "react";
import {origins,states} from "./model";

type EventRow={day:string;host:string;source:keyof typeof origins};
type Counts=Record<string,number>;
type Activity={
  start:string;end:string;limited:boolean;categories:Record<string,string>;
  records:(EventRow & {record:string;kind:string;counts:Counts;pending:Counts;basis:Record<string,string[]>})[];
  changes:(EventRow & {decision:keyof typeof states;total:number})[];
};
export default function Security({data}:{data:Activity}){
  const [source,setSource]=useState("");
  const [host,setHost]=useState("");
  const [date,setDate]=useState("");
  const matches=(r:EventRow)=>(source?r.source===source:r.source!=="fixture")&&(!host||r.host===host);
  const records=data.records.filter(matches), changes=data.changes.filter(matches);
  const selected=records.filter(r=>!date||date===r.day);
  const edits=changes.filter(r=>r.day===date);
  const hosts=[...new Set([...data.records,...data.changes].map(r=>r.host))].sort();
  const days=Array.from({length:91},(_,i)=>new Date(Date.parse(data.start)+i*86400000).toISOString().slice(0,10));
  const offset=(new Date(data.start).getUTCDay()+6)%7;
  const totals:Counts={};
  for(const r of records) totals[r.day]=(totals[r.day]||0)+1;
  for(const r of changes) totals[r.day]=(totals[r.day]||0)+r.total;
  return <div className="grid min-w-0 gap-5 pb-12">
    <div className="flex flex-wrap gap-3">
      <select className="control max-w-full" aria-label="Evidence source" value={source} onChange={e=>{setSource(e.target.value);setDate("")}}>
        <option value="">Owner supplied + imported</option>
        {Object.entries(origins).map(([v,name])=><option key={v} value={v}>{name}</option>)}
      </select>
      <select className="control max-w-full" aria-label="Activity hostname" value={host} onChange={e=>{setHost(e.target.value);setDate("")}}>
        <option value="">All authorized hosts</option>{hosts.map(h=><option key={h}>{h}</option>)}
      </select>
    </div>
    {data.limited&&<p role="status">Partial history · latest 200 assessments and up to 1,000 grouped updates.</p>}
    <section className="pulse-card min-w-0">
      <span className="pulse-label">{data.start} — {data.end} UTC</span>
      <h2 className="my-2 text-xl font-semibold">Security activity</h2>
      <p>{records.length} completed or partial records by creation day · {changes.reduce((n,c)=>n+c.total,0)} remediation updates</p>
      <div className="my-5 overflow-x-auto">
        <div className="mx-auto grid w-full min-w-80 max-w-xl grid-flow-col grid-rows-7 gap-1">
          {Array.from({length:offset},(_,i)=><span key={i}/>)}
          {days.map(day=>{
            const n=totals[day]||0;
            const label=day+" UTC · "+n+" events";
            return <button key={day} aria-label={label} title={label} aria-pressed={day===date}
              className="h-7 rounded-md border border-current/10 transition hover:border-current aria-pressed:ring-2 aria-pressed:ring-inset"
              style={{background:n?"rgba(13, 181, 157,"+Math.min(1,.25+n*.15)+")":"var(--soft)"}}
              onClick={()=>setDate(date===day?"":day)}/>;
          })}
        </div>
      </div>
      <p>Monday to Sunday, top to bottom. Darker teal indicates more events. Select a day to filter.</p>
      {date&&<div className="pulse-turn" aria-live="polite"><button className="pulse-chip" onClick={()=>setDate("")}>{date} · Clear filter ×</button>
        {!totals[date]&&<p>No recorded activity.</p>}
        {selected.map(r=><p className="break-all" key={r.record}>{r.host} · {origins[r.source]} · {r.kind}</p>)}
        {edits.map((r,i)=><p className="break-all" key={i}>{r.host} · {origins[r.source]} · {states[r.decision]} × {r.total}</p>)}
      </div>}
    </section>
    <section className="pulse-card min-w-0">
      <h2 className="text-xl font-semibold">OWASP Top 10 · 2025</h2>
      <p className="my-3">Observations across {selected.length} records. Repeated findings count each time. Pending includes open and in progress today. These mappings do not establish test coverage or compliance.</p>
      {Object.entries({...data.categories,other:"Unmapped findings"}).map(([code,name])=>{
        const rows=selected.filter(r=>r.counts[code]);
        const count=rows.reduce((n,r)=>n+r.counts[code],0);
        const pending=rows.reduce((n,r)=>n+(r.pending[code]||0),0);
        return <details key={code} className="border-t border-current/15 py-3">
          <summary className="cursor-pointer"><strong className="mr-3">{code==="other"?"—":code}</strong>{name}
            <span className="block text-sm opacity-80 md:float-right">{count?count+" observations · "+pending+" pending":"No mapped evidence"}</span>
          </summary>
          {!count&&<p>No matching observations in this selection. Risk remains unknown.</p>}
          {rows.map(r=><a key={r.record} className="pulse-turn block break-words underline" href={"/dashboard/reports?record="+r.record}>
            {r.day} · {r.host} · {origins[r.source]} · {r.counts[code]} · {r.basis[code].join(", ")} · Preview report
          </a>)}
        </details>
      })}
    </section>
  </div>
}
