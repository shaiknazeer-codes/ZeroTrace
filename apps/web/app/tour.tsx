"use client";

import {useRef,useState} from "react";
import {Play} from "lucide-react";

const chapters=[
  {time:3,title:"Verify ownership",text:"Sign in and open Targets. Register the exact hostname without a URL or path. Publish the TXT record in DNS and select Verify DNS, or use the file option. Confirm your permission and grant authorization."},
  {time:15,title:"Import evidence",text:"In Overview, open the import panel. Choose the authorized site and a supported JSON file with secrets removed. Select Import JSON. Open the finding to read the evidence and check its source."},
  {time:23,title:"Create a report",text:"Follow Create report from the finding. Check the selected assessment and generate the report. Read the priority issue, follow the suggested steps and verify the fix. Download PDF or JSON and store it privately."}
];

export default function Tour(){
  const ref=useRef<HTMLVideoElement>(null);
  const [started,setStarted]=useState(false);
  const [error,setError]=useState(false);
  function play(time:number){
    const video=ref.current;
    if(!video)return;
    video.controls=true;
    video.currentTime=time;
    setStarted(true);
    video.play().catch(e=>{if(e.name!=="AbortError")setError(true)});
  }
  return <section id="tour" className="wrap tour" aria-labelledby="tour-title">
    <div className="chapter"><span>02 / Product tour</span><span>00:42 &nbsp; / &nbsp; AI narration</span></div>
    <h2 id="tour-title" className="reveal">See ZeroTrace in action.</h2>
    <div className="cinema">
      <video ref={ref} width={1280} height={720} preload="none" playsInline controls={started}
        poster="/tour-poster.jpg" src="/zerotrace-tour.mp4" aria-label="Your first ZeroTrace security report, a 42-second walkthrough with AI narration and English captions"
        onEnded={()=>setStarted(false)} onPlay={()=>setStarted(true)} onError={()=>setError(true)}>
        <track kind="captions" src="/tour.vtt" srcLang="en" label="English"/>
      </video>
      {!started && <button type="button" className="watch" aria-label="Play the 42-second tour" onClick={()=>play(0)}>
        <span><Play fill="currentColor" size={30} aria-hidden="true"/></span>
      </button>}
    </div>
    {error && <p role="alert">Playback unavailable. <a href="/zerotrace-tour.mp4" download>Download the tour</a> or read the steps below.</p>}
    <div className="jump" aria-label="Video chapters">
      {chapters.map(({title,time})=><button key={time} onClick={()=>play(time)} type="button">
        <span>0:{String(time).padStart(2,"0")}</span>{title}</button>)}
    </div>
    <details><summary>Read the walkthrough</summary>
      {chapters.map(({title,text})=><p key={title}><strong>{title}. </strong>{text}</p>)}
    </details>
  </section>;
}