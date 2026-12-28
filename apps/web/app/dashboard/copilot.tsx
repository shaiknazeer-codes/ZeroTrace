"use client";
import {useState,useTransition} from "react";
import {Sparkles} from "lucide-react";
import {ask,type Answer} from "./updates";
import {compare,status,type Run} from "./model";

const questions=[
  ["priority","What should I address first?"],
  ["checklist","Make a checklist"],
  ["critical","Unresolved critical findings"],
  ["compare","What changed?"],
  ["beginner","Explain in simple terms"],
  ["impact","Who could be affected?"],
  ["fix","How should I fix this?"],
  ["verify","How can I verify the fix?"]
];
type Turn={prompt:string;answer:Answer|string};

export default function Copilot({run,previous}:{run:Run;previous?:Run}){
  const issues=run.checks.map((check,i)=>({check,slot:i+1})).filter(x=>x.check.outcome==="observed");
  const [slot,setSlot]=useState(issues[0]?.slot??0);
  const [consent,setConsent]=useState(false);
  const [turns,setTurns]=useState<Turn[]>([]);
  const [busy,start]=useTransition();
  const [input,setInput]=useState("");
  function respond(key:string,text:string,position=slot){
    const save=(answer:Answer|string)=>setTurns(prev=>[{prompt:text,answer},...prev].slice(0,6));
    if(key==="compare"){
      if(!previous)return save("No earlier record for this target, source and ruleset in this view.");
      const diff=compare(previous,run);
      const count=(value:string)=>diff.filter(d=>d.change===value).length;
      const refs=diff.filter(d=>d.b&&d.change!=="Same").map(d=>"E"+(run.checks.indexOf(d.b!)+1));
      return save("Local comparison with "+previous.created_at.slice(0,10)+" · "+count("Added")+" added, "+count("Changed")+" changed, "+count("Absent")+" absent. "+refs.join(", ")+" Absence does not confirm resolution.");
    }
    if(key==="critical"||key==="pending"){
      const list=issues.filter(({check})=>["open","in_progress"].includes(status(run,check))&&(key==="pending"||check.severity==="critical"));
      return save("Local record · "+list.length+" pending "+(key==="critical"?"critical ":"")+"findings. "+list.map(i=>"E"+i.slot+" "+i.check.label).join(" · "));
    }
    if(!key)return save("Try ‘Explain E2’, ‘How do I fix it?’, ‘What changed?’ or ‘Show open findings’.");
    if(["priority","checklist"].includes(key))position=0;
    else if(!issues.some(i=>i.slot===position))return save("Choose an observed finding on this record.");
    else setSlot(position);
    if(!consent)return save("Approve the limited evidence request before asking for AI guidance.");
    text=(position?"E"+position+" · ":"Whole record · ")+text;
    start(async()=>{
      try{save(await ask(run.id,key,position,consent))}
      catch{save("Connection interrupted. Please try again.")}
    });
  }
  function submit(){
    const text=input.trim();
    if(!text||busy)return;
    setInput("");
    const ref=text.match(/\be(\d+)\b/i);
    const intents:[RegExp,string][]=[
      [/compar|chang|diff/i,"compare"],[/critical/i,"critical"],[/checklist|action plan/i,"checklist"],
      [/pending|open|unresolved/i,"pending"],[/first|priorit/i,"priority"],[/verify|test|confirm/i,"verify"],
      [/fix|repair|remedia/i,"fix"],[/impact|affect|harm/i,"impact"],[/explain|simple|beginner|mean|what is/i,"beginner"]
    ];
    respond(intents.find(([re])=>re.test(text))?.[1]??"",text,ref?Number(ref[1]):slot);
  }
  return <details className="mt-4 border-t border-current/15 pt-4">
    <summary className="flex items-center gap-2 font-semibold"><Sparkles size={18}/>Ask security copilot</summary>
    <p className="my-3">Ask about a finding by number, then follow up on the selection. Questions match supported topics locally. Your typed text stays in this tab. Comparisons and open findings work without AI. Answers stay here until you switch records or leave. Check the cited evidence before acting.</p>
    {issues.length>0&&<select className="control w-full" aria-label="Copilot finding" disabled={busy} value={slot} onChange={e=>setSlot(Number(e.target.value))}>
      {issues.map(({check,slot})=><option key={slot} value={slot}>E{slot} · {check.label}</option>)}
    </select>}
    <label className="my-4 block text-sm">
      <input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> I approve sending the source type, categories, references, outcomes and severities to the AI provider. Google may use free-tier content to improve its products.
    </label>
    <form className="mb-3 flex flex-wrap gap-2" onSubmit={e=>{e.preventDefault();submit()}}>
      <input aria-label="Ask about evidence" className="control min-w-0 flex-1" placeholder="Explain E2 in simple terms" value={input} maxLength={200} disabled={busy} onChange={e=>setInput(e.target.value)}/>
      <button className="pulse-chip" disabled={busy||!input.trim()}>Ask</button>
    </form>
    <div className="flex flex-wrap gap-2">{questions.map(([key,text],i)=>i<4||slot?
      <button type="button" className="pulse-chip" key={key} disabled={busy||(!consent&&!["critical","compare"].includes(key))} onClick={()=>respond(key,text)}>{text}</button>:null)}</div>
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
    {turns.length>0&&<button className="mt-4 underline" disabled={busy} onClick={()=>{setTurns([]);setInput("");setSlot(issues[0]?.slot??0)}}>Clear conversation</button>}
  </details>
}
