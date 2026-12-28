"use client";
import {useState,useTransition} from "react";
import {issueDraft} from "./updates";

export default function GithubDraft({record,slot}:{record:string;slot:number}){
  const [repo,setRepo]=useState("");
  const [draft,setDraft]=useState<Awaited<ReturnType<typeof issueDraft>>>(null);
  const [error,setError]=useState("");
  const [approved,approve]=useState(false);
  const [busy,start]=useTransition();
  const valid=/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?\/[a-zA-Z0-9_.-]{1,100}$/.test(repo)&&!/^\.{1,2}$/.test(repo.split("/")[1]);
  return <details className="my-4 text-sm">
    <summary>GitHub issue</summary>
    <p className="my-2">Choose a repository you control. Prefer a private repository for security work.</p>
    <input className="control max-w-full" aria-label="GitHub repository" placeholder="owner/repository" maxLength={140}
      disabled={busy} value={repo} onChange={e=>{setRepo(e.target.value.trim());setDraft(null);approve(false);setError("")}}/>
    <button type="button" className="pulse-chip" disabled={busy||!valid} onClick={()=>start(async()=>{
      setError("");approve(false);setDraft(null);
      const result=await issueDraft(record,slot).catch(()=>null);
      if(result)setDraft(result);
      else setError("Preview unavailable. Check authorization and request limits.");
    })}>Preview issue</button>
    {error&&<p role="alert">{error}</p>}
    {draft&&<div className="mt-3 break-words">
      <strong>{draft.title}</strong><p className="my-3 whitespace-pre-wrap">{draft.body}</p>
      <p>GitHub and browser history may retain the draft URL. Published issues follow repository visibility.</p>
      <label className="my-3 block"><input type="checkbox" checked={approved} onChange={e=>approve(e.target.checked)}/> I approve sharing this draft with GitHub for {repo}.</label>
      {approved&&<a className="underline" rel="noreferrer noopener" target="_blank"
        href={"https://github.com/"+repo+"/issues/new?"+new URLSearchParams(draft)}>Open draft on GitHub</a>}
      <p>Review the destination and select Create issue on GitHub to publish.</p>
    </div>}
  </details>
}
