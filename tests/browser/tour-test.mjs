import {chromium} from "playwright-core";
import assert from "node:assert/strict";
import {mkdir} from "node:fs/promises";
await mkdir("artifacts",{recursive:true});
const base="http://127.0.0.1:3000";
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||"C:/Program Files/Google/Chrome/Application/chrome.exe"});
try{
  for(const width of [1440,390,320]){
    const p=await browser.newPage({viewport:{width,height:930},reducedMotion:"reduce",colorScheme:width===390?"dark":"light"});
    p.setDefaultTimeout(10000);
    const errors=[];
    p.on("pageerror",e=>errors.push(e.message));
    await p.route("**/*",r=>new URL(r.request().url()).origin===base?r.continue():r.abort());
    await p.goto(base+"/#tour",{waitUntil:"networkidle"});
    const video=p.locator("video");
    assert(await video.evaluate(v=>v.paused));
    await p.locator("#tour").screenshot({path:"artifacts/tour-"+width+".png"});
    await p.getByRole("button",{name:"Play the 42-second tour"}).click();
    await p.waitForFunction(()=>document.querySelector("video").currentTime>.5);
    assert(await video.evaluate(v=>!v.muted&&v.volume>0&&v.videoWidth===1280&&v.duration>41.9&&v.duration<42.2&&v.controls));
    for(const [name,start] of [["Verify ownership",3],["Import evidence",15],["Create a report",23]]){
      await p.locator(".jump").getByText(name).click();
      await p.waitForFunction(t=>{const v=document.querySelector("video");return v.currentTime>=t&&v.currentTime<t+2&&!v.paused&&!v.seeking},start);
    }
    await video.evaluate(v=>{v.pause();v.textTracks[0].mode="hidden"});
    await p.waitForFunction(()=>document.querySelector("video").textTracks[0].cues?.length===11);
    if(width===1440){
      await video.evaluate(async v=>{
        v.controls=false;
        const grid=document.createElement("div");
        grid.id="frames";grid.style="display:grid;grid-template-columns:repeat(3,420px);width:1260px";
        document.body.prepend(grid);
        for(let t=5;t<=37;t+=4){
          await new Promise(res=>{v.onseeked=res;v.currentTime=t+.48});
          const c=document.createElement("canvas");c.width=420;c.height=236;grid.append(c);
          c.getContext("2d").drawImage(v,0,0,420,236);
        }
      });
      await p.locator("#frames").screenshot({path:"artifacts/tour-frames.png"});
      await p.locator("#frames").evaluate(el=>el.remove());
    }
    await video.evaluate(v=>{v.currentTime=41.75;return v.play()});
    await p.getByRole("button",{name:"Play the 42-second tour"}).waitFor();
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth),width);
    assert.deepEqual(errors,[]);
    console.log("Playback, chapters, captions and end state passed",width);
    await p.close();
  }
}finally{await browser.close()}
