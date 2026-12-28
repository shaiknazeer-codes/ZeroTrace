"use client";

import {useState} from "react";
import {Printer,RotateCcw} from "lucide-react";
import Brand from "../brand";
import Theme from "../theme";
import Health from "../dashboard/health";
import {states,status,type Run} from "../dashboard/model";

const controls=[
  ["Certificate trust","Renew the certificate and confirm the complete chain and hostname match."],
  ["HTTPS transport policy","Confirm HTTPS works on all routes before enabling HSTS."],
  ["Referrer policy","Limit referrer details and check an external link in staging."],
  ["Cookie transport","Enable Secure for session cookies and confirm it in browser storage."],
  ["Script access to cookies","Keep server-managed session cookies HttpOnly. Verify after a fresh login."],
  ["Content security policy","Test approved script sources in report-only mode before enforcing the policy."],
  ["TLS protocol","Use a modern TLS configuration."],
  ["Cookie site policy","Review SameSite settings against the sign-in flow."],
  ["Content type handling","Serve accurate MIME types with nosniff."]
];
const records=[6,5,5,3,4,2,2,1].map<Run>((count,i)=>({
  id:"demo-"+i,target_id:"sample",hostname:"studio.example",actor:"Demo",file_sha256:null,
  status:"completed",created_at:"2026-12-"+String(i*3+1).padStart(2,"0")+"T10:00:00Z",
  ruleset:"demo-1",source:"fixture",reason:null,coverage:100,remediation:{},
  checks:controls.map(([label],j)=>{
    const flagged=j>=6-count&&j<6;
    return {label,rule:"D"+j,outcome:flagged?"observed":"pass",
      severity:flagged?(j===0?"high":j<4?"medium":"low"):null,
      evidence:flagged?"Missing in the simulated record":"Present in the simulated record"};
  })
})).reverse();

export default function Demo(){
  const [id,setId]=useState(records[0].id);
  const [edits,setEdits]=useState<Record<string,Record<string,string>>>({});
  const [version,reset]=useState(0);
  const run={...records.find(r=>r.id===id)!,remediation:edits[id]??{}};
  const issues=run.checks.filter(c=>c.outcome==="observed");
  const active=issues.filter(c=>["open","in_progress"].includes(status(run,c))).length;
  return <main className="public min-h-screen">
    <div className="mx-auto w-[91%] max-w-5xl pb-16">
      <header className="flex items-center justify-between py-6"><Brand/><Theme/></header>
      <div className="pulse-label">Interactive demo · Synthetic data</div>
      <h1 className="mt-2 text-3xl font-semibold tracking-tight sm:text-5xl">Security overview</h1>
      <p className="my-4 max-w-2xl">Choose a date to compare checks, then update a finding below. This example runs in your browser. Refresh to discard your edits.</p>
      <div className="mb-5 flex flex-wrap gap-2 print:hidden">
        <button className="pulse-chip" onClick={()=>{setEdits({});setId(records[0].id);reset(v=>v+1)}}><RotateCcw size={15}/> Reset demo</button>
        <button className="pulse-chip" onClick={()=>window.print()}><Printer size={15}/> Print or save PDF</button>
      </div>
      <Health key={version} runs={records} demo onSelect={setId}/>
      <section className="pulse-card mt-5">
        <h2>Findings · {run.created_at.slice(0,10)}</h2>
        <p aria-live="polite">{active} open or in progress · {issues.length} recorded</p>
        {issues.map(c=><article key={c.rule} className="pulse-turn break-inside-avoid">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-semibold">{c.label} · {c.severity}</h3>
            <select className="control print:hidden" aria-label={"Status for "+c.label} value={status(run,c)}
              onChange={e=>setEdits({...edits,[id]:{...run.remediation,[c.rule]:e.target.value}})}>
              {Object.entries(states).map(([v,label])=><option key={v} value={v}>{label}</option>)}
            </select>
            <span className="hidden print:block">{states[status(run,c) as keyof typeof states]}</span>
          </div>
          <p>{c.evidence}</p>
          <div className="pulse-label">Example guidance · written for this demo</div>
          <p>{controls[Number(c.rule.slice(1))][1]}</p>
        </article>)}
      </section>
      <a className="mt-6 inline-block font-semibold underline print:hidden" href="/">Back to ZeroTrace</a>
    </div>
  </main>
}
