"use client";

import {useState} from "react";
import {Activity,ChevronRight} from "lucide-react";
import {measure,origins,type Run} from "./model";
import Copilot from "./copilot";

const day=(r:Run)=>r.created_at.slice(0,10);
export default function Health({runs,demo=false,onSelect}:{runs:Run[];demo?:boolean;onSelect?:(id:string)=>void}){
  const [id,setId]=useState("");
  const choices=runs.filter(r=>["completed","partial"].includes(r.status)&&r.checks.length&&!r.ruleset.startsWith("cyclonedx-"));
  const current=choices.find(r=>r.id===id)??choices[0];
  if(!current)return <div className="pulse-card"><h2>Security health</h2>
    <p>Complete an owner assessment to see a score. Import a report to review findings with Copilot.</p></div>;
  function select(value:string){setId(value);onSelect?.(value)}
  const points=choices.filter(r=>r.target_id===current.target_id&&r.ruleset===current.ruleset&&r.source===current.source)
    .sort((a,b)=>a.created_at.localeCompare(b.created_at));
  const index=points.indexOf(current);
  const start=Math.max(0,Math.min(index-4,points.length-8));
  const visible=points.slice(start,start+8);
  const {score,observed,passed,unknown}=measure(current);
  const previous=index?measure(points[index-1]).score:null;
  const delta=score===null||previous===null?null:score-previous;
  const max=Math.max(1,...visible.map(r=>measure(r).observed));
  const imported=current.source==="import";
  return <section className="pulse-card">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="flex items-center gap-2"><Activity size={20}/> Security health</h2>
      <select className="control max-w-full min-w-0 truncate" value={current.id} aria-label="Health record" onChange={e=>select(e.target.value)}>
        {choices.map(r=><option key={r.id} value={r.id}>{day(r)} · {origins[r.source]} · {r.hostname} · {r.id.slice(0,6)}</option>)}
      </select>
    </div>
    <div className="grid min-w-0 gap-6 py-6 lg:grid-cols-[1fr_1.2fr]">
      <div className="flex flex-wrap items-center gap-5" aria-live="polite">
        <div className="pulse-ring">
          <svg viewBox="0 0 120 120" aria-hidden="true">
            <circle cx="60" cy="60" r="53" stroke="var(--line)"/>
            <circle cx="60" cy="60" r="53" stroke="var(--blue)" pathLength="100" strokeDasharray="100" strokeDashoffset={100-(score??0)}/>
          </svg>
          <strong>{score??"—"}</strong><small>{score===null?"Unscored":"/ 100"}</small>
        </div>
        <div className="min-w-0 flex-1 basis-40">
          <span className="pulse-label">{origins[current.source]}</span>
          <h3 className="my-1 break-all font-semibold">{current.hostname}</h3>
          <p>{day(current)} · {observed} {observed===1?"finding":"findings"}</p>
          <p>{imported?"Coverage unavailable":passed+" passed · "+unknown+" unknown"}</p>
          {!imported && <p>Coverage {current.coverage??"—"}%</p>}
          {delta!==null&&<p>{delta>0?"+":""}{delta} points vs previous</p>}
        </div>
      </div>
      <div className="min-w-0">
        <h3 className="font-semibold">Assessment timeline</h3>
        <p>{imported?"Reported findings":"Health score"} · {current.ruleset}</p>
        <div className="pulse-bars">
          {visible.map(r=>{
            const m=measure(r), value=imported?m.observed:m.score;
            return <button key={r.id} type="button" aria-pressed={r.id===current.id}
              aria-label={day(r)+" · "+(value??"Unscored")+" · "+r.id.slice(0,6)}
              title={day(r)} onClick={()=>select(r.id)}>
              <b>{value??"—"}</b>
              <i style={{height:Math.max(3,68*(value??0)/(imported?max:100))}}/>
              <small>{day(r).slice(8)}</small>
            </button>
          })}
        </div>
        <p className="flex justify-between gap-2"><span>{day(visible[0])}</span><span>{day(visible[visible.length-1])}</span></p>
      </div>
    </div>
    <details><summary className="flex items-center gap-1 text-sm font-semibold"><ChevronRight size={16}/>How to read this score</summary>
      <p className="mt-2">Each of nine checks has equal weight. The score is the percentage that passed, rounded to a whole number. Unknowns earn no points. At least six checks must be conclusive. A score describes this record only. Changing remediation status does not change measured evidence.</p>
      <p className="mt-2">Imports lack a complete checklist, so their bars count reported findings. Select a bar to inspect that date. Only the same target, source and rule version appear together. Synthetic results describe an example.</p>
    </details>
    {!demo && <Copilot previous={points[index-1]} key={current.id} run={current}/>}
  </section>
}
