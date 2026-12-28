"use client";
import {useState,useTransition} from "react";
import {Sparkles} from "lucide-react";
import {ask,type Answer} from "./updates";
import type {Run} from "./model";

const questions=[
  ["priority","What should I address first?"],
  ["impact","Who could be affected?"],
  ["fix","How should I fix this?"],
  ["verify","How can I verify the fix?"]
];
type Turn={prompt:string;answer:Answer|string};

export default function Copilot({run}:{run:Run}){
  const issues=run.checks.map((check,i)=>({check,slot:i+1})).filter(x=>x.check.outcome==="observed");
  const [slot,setSlot]=useState(issues[0]?.slot??0);
  const [consent,setConsent]=useState(false);
  const [turns,setTurns]=useState<Turn[]>([]);
  const [busy,start]=useTransition();
  return <details className="mt-4 border-t border-current/15 pt-4">
    <summary className="flex items-center gap-2 font-semibold"><Sparkles size={18}/>Ask security copilot</summary>
    <p className="my-3">Choose a question about this record. Answers stay here until you switch records or leave. Check the cited evidence before acting.</p>
    {issues.length>0&&<select className="control w-full" aria-label="Copilot finding" disabled={busy} value={slot} onChange={e=>setSlot(Number(e.target.value))}>
      {issues.map(({check,slot})=><option key={slot} value={slot}>E{slot} · {check.label}</option>)}
    </select>}
    <label className="my-4 block text-sm">
      <input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> I approve sending the source type, categories, references, outcomes and severities to the AI provider. Google may use free-tier content to improve its products.
    </label>
    <div className="flex flex-wrap gap-2">{questions.map(([key,text],i)=>!i||slot?
      <button type="button" className="pulse-chip" key={key} disabled={busy||!consent} onClick={()=>{
        const position=i?slot:0;
        start(async()=>{
          let answer:Answer|string;
          try{answer=await ask(run.id,key,position,consent)}
          catch{answer="Connection interrupted. Please try again."}
          setTurns(previous=>[{prompt:(position?"E"+position+" · ":"Whole record · ")+text,answer},...previous].slice(0,6));
        })
      }}>{text}</button>:null)}</div>
    <div aria-live="polite">
      {busy&&<p className="mt-3">Reviewing evidence…</p>}
      {turns.map(({prompt,answer},i)=><article key={turns.length+"-"+i+"-"+prompt} className="pulse-turn">
        <strong>{prompt}</strong>
        {typeof answer==="string"?<p>{answer}</p>:<>
          <span className="pulse-label">AI guidance · unverified</span>
          {[answer.explanation,...answer.remediation,...answer.hypotheses].map((note,j)=><div key={j}>
            <p>{j>answer.remediation.length&&<strong>Hypothesis · </strong>}{note.text}</p>
            {note.refs.map(ref=>{
              const c=run.checks[Number(ref.slice(1))-1];
              return c&&<details key={ref}><summary className="text-sm">{ref} · {c.label}</summary><p>{c.evidence}</p></details>
            })}
          </div>)}
        </>}
      </article>)}
    </div>
    {turns.length>0&&<button className="mt-4 underline" onClick={()=>setTurns([])}>Clear conversation</button>}
  </details>
}
