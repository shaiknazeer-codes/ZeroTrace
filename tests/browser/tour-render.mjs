// Run after tour-capture.mjs with mp4-muxer 5.2.2 installed in artifacts/mux.
import {chromium} from "playwright-core";
import {readFile,writeFile} from "node:fs/promises";
const dir="artifacts/tour/",out="apps/web/public/";
const shots=JSON.parse(await readFile(dir+"shots.json","utf8"));
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||"C:/Program Files/Google/Chrome/Application/chrome.exe"});
const p=await browser.newPage();
p.on("console",m=>console.log(m.text().slice(0,160)));
try{
  const base="http://127.0.0.1:3417";
  await p.route("**/*",async route=>{
    const u=new URL(route.request().url());
    if(u.origin!==base) return route.abort();
    if(u.pathname.startsWith("/tour-source/"))return route.fulfill({path:dir+u.pathname.split("/").pop()});
    return route.continue();
  });
  await p.goto(base,{waitUntil:"networkidle"});
  await p.evaluate((await readFile("artifacts/mux/node_modules/mp4-muxer/build/mp4-muxer.js","utf8"))+"\nwindow.mux=Mp4Muxer;");
  await p.exposeFunction("save",async(file,url)=>writeFile(file,Buffer.from(url.split(",")[1],"base64")));
  await p.evaluate(async({shots,out,dir})=>{
    const fps=24,seconds=42,rate=48000;
    const canvas=document.createElement("canvas");canvas.width=1280;canvas.height=720;
    const c=canvas.getContext("2d",{alpha:false,willReadFrequently:true});
    const load=async name=>{const img=new Image();img.src="/tour-source/"+name+".png";await img.decode();return img};
    const shield=await load("shield");
    for(const shot of shots)shot.image=await load(shot.name);
    await document.fonts.ready;
    const copy=[
      ["Targets","Register your hostname","Enter the domain only, without https:// or a page path."],
      ["Targets","Prove you own the site","Publish the TXT record in your DNS settings, then select Verify DNS."],
      ["Targets","Grant permission","Confirm the exact hostname and authorize only a site you control."],
      ["Overview","Import your evidence","Choose your site, select a supported JSON file and click Import JSON."],
      ["Overview","Open a finding","Select a finding to see its source, severity and supporting evidence."],
      ["Overview","Choose the source record","Review the evidence, then follow Create report for this assessment."],
      ["Reports","Build your report","Confirm the selected assessment and click Create report."],
      ["Reports","Read the fix","Start with the priority finding. Follow the steps and verify the change."],
      ["Reports","Download your report","Choose PDF for people or JSON for tools. Keep both files private."]
    ];
    const blue="#93bcff",white="#f7faff";
    const clamp=n=>Math.min(1,Math.max(0,n));
    const ease=n=>{let x=clamp(n);return x*x*(3-2*x)};
    function text(value,x,y,size,color=white,weight=700,max=1150){
      c.font=weight+" "+size+'px "Manrope Variable",Arial';
      c.fillStyle=color;c.fillText(value,x,y,max)
    }
    function box(x,y,w,h,r,fill){
      c.beginPath();c.roundRect(x,y,w,h,r);c.fillStyle=fill;c.fill()
    }
    const background=document.createElement("canvas");background.width=1280;background.height=720;
    let bg=c.createRadialGradient(980,110,10,880,410,850);
    bg.addColorStop(0,"#315dfe");bg.addColorStop(.47,"#172e84");bg.addColorStop(1,"#080e20");
    c.fillStyle=bg;c.fillRect(0,0,1280,720);
    for(let x=0;x<1280;x+=26)for(let y=0;y<720;y+=26){c.fillStyle="#ffffff20";c.fillRect(x,y,1.5,1.5)}
    background.getContext("2d").drawImage(canvas,0,0);
    const cursor=new Path2D("M0 0 L9 34 L15 25 L24 40 L31 36 L22 21 L34 20 Z");
    const logo=new Path2D("M30 12A13.5 13.5 0 0 0 5 22L22 5M6 24a13.5 13.5 0 0 0 25-10L14 31");
    function frame(t){
      c.drawImage(background,0,0);
      c.save();c.translate(58,32);c.lineWidth=4;c.strokeStyle=blue;c.stroke(logo);c.restore();
      text("ZeroTrace",104,59,27);
      c.textAlign="right";text("DEMO WORKSPACE     /     SAMPLE DATA",1218,55,16,"#e0ebff",650);c.textAlign="left";
      if(t<3||t>=39){
        let start=t<3,local=start?t:t-39;
        c.save();c.translate(0,32*(1-ease(local/.7)));c.globalAlpha=.15+.85*ease(local/.45);
        text(start?"PRODUCT TOUR     /     42 SEC":"NEXT STEP",70,224,21,blue,750);
        text(start?"Your first":"Ready to",66,335,92,white,720);
        text(start?"security report.":"get started?",66,440,89,"#b5d2ff",720,675);
        text(start?"From ownership to a clear plan of action.":"Sign in and open Targets to add your site.",70,520,27,white,520,630);
        c.restore();
        c.save();c.translate(986,367+Math.sin(t*2)*10);c.rotate(-.10+.10*ease(local/1.4));
        c.drawImage(shield,-292,-292,584,584);c.restore();
      }else{
        const index=Math.floor((t-3)/4),s=shots[index],local=t-3-4*index;
        const [chapter,title,caption]=copy[index],r=s.rect,h=s.hit;
        const [w,height]=s.size;
        const hx=h.x+(index===5?60:index===7?53:h.width*.52),hy=h.y+h.height*.53;
        const push=ease((local-.55)/2.2);
        let zoom=[1.22,1.22,1.22,1.22,1.22,1.22,1.22,1.44,1.46][index];
        zoom+=push*[.07,.045,.085,.07,.46,.065,.07,.07,.16][index];
        const W=1120,H=432,sw=W/zoom,sh=H/zoom;
        const cx=r.x+r.width/2+(index===4?(hx-r.x-r.width/2)*push*.37:0);
        let cy=r.y+r.height/2;
        if(index===7)cy=r.y+150+ease((local-.42)/2.7)*(r.height-275);
        if(index===8)cy+=86;
        if(index===4)cy-=52;
        if(index===2)cy-=8;
        if(index===5)cy+=16*push;
        if(index===0)cy+=12;
        const x=Math.max(0,Math.min(w-sw,cx-sw/2)),y=Math.max(0,Math.min(height-sh,cy-sh/2));
        c.save();c.translate(80,95+24*(1-ease(local/.4)));c.globalAlpha=.45+.55*ease(local/.36);
        c.shadowColor="#0008";c.shadowBlur=30;c.shadowOffsetY=12;box(0,0,W,H,22,"#0c101b");c.shadowColor="transparent";
        c.save();c.clip();
        const a=s.image.width/w,b=s.image.height/height;
        c.drawImage(s.image,x*a,y*b,sw*a,sh*b,0,0,W,H);
        const pointX=(hx-x)*zoom,pointY=(hy-y)*zoom;
        if(index!==7){
          const move=ease((local-.65)/1.95);
          const X=pointX+(pointX>550?-235:215)*(1-move),Y=pointY+(pointY>220?-110:93)*(1-move);
          c.save();c.translate(X,Y);
          const pulse=clamp((local-2.68)/.64);
          if(pulse>0){c.beginPath();c.arc(0,0,8+pulse*49,0,Math.PI*2);c.lineWidth=4;c.strokeStyle="rgba(109,202,255,"+(1-pulse)+")";c.stroke()}
          const k=1-.22*Math.sin(Math.PI*clamp((local-2.58)/.29));c.scale(k,k);
          c.lineJoin="round";c.lineWidth=3;c.strokeStyle="#08102a";c.fillStyle="white";c.stroke(cursor);c.fill(cursor);c.restore();
        }
        c.restore();c.strokeStyle="#ffffff40";c.lineWidth=2;c.beginPath();c.roundRect(0,0,W,H,22);c.stroke();c.restore();
        c.save();c.translate(80,563);text("0"+(index+1)+"   /   "+chapter.toUpperCase(),0,0,17,blue);
        text(title,0,51,42,white,760);
        text(caption,0,93,27,"#e6ecff",550,1120);c.restore();
      }
      const cut=(t+1)%4;
      if(t>2.65 && (cut<.19||cut>3.81)){
        const u=(cut<1?cut:cut-4)+.19;
        c.save();c.transform(1,0,-.22,1,-1880+u*9000,0);
        c.fillStyle="#345bff";c.fillRect(0,0,1630,720);c.fillStyle="#a2caff";c.fillRect(1630,0,25,720);c.restore()
      }
      c.fillStyle="#ffffff25";c.fillRect(0,715,1280,5);c.fillStyle="#8ae4ff";c.fillRect(0,715,1280*t/seconds,5);
    }
    frame(1.5);await window.save(out+"tour-poster.jpg",canvas.toDataURL("image/jpeg",.94));
    const mp4=new mux.Muxer({target:new mux.ArrayBufferTarget(),video:{codec:"avc",width:1280,height:720},
      audio:{codec:"aac",numberOfChannels:1,sampleRate:rate},fastStart:"in-memory",firstTimestampBehavior:"offset"});
    let failure;
    const enc=new VideoEncoder({output:(chunk,meta)=>mp4.addVideoChunk(chunk,meta),error:e=>{failure=e}});
    enc.configure({codec:"avc1.4d0028",width:1280,height:720,bitrate:2050000,framerate:fps,avc:{format:"avc"}});
    const audio=new AudioEncoder({output:(chunk,meta)=>mp4.addAudioChunk(chunk,meta),error:e=>{failure=e}});
    audio.configure({codec:"mp4a.40.2",numberOfChannels:1,sampleRate:rate,bitrate:96000});
    const music=new Float32Array(seconds*rate);
    function tone(at,hz,dur,level,sweep=0){
      for(let j=0;j<dur*rate;j++){
        const i=Math.round(at*rate)+j,t=j/rate;if(i>=music.length)break;
        music[i]+=level*Math.sin(2*Math.PI*(hz*t+sweep*(1-Math.exp(-33*t))))*
          Math.min(1,t/.009)*Math.exp(-4*t/dur)*Math.min(1,(dur-t)*50)*clamp((seconds-i/rate)/1.8);
      }
    }
    const note=n=>440*Math.pow(2,(n-69)/12);
    for(let bar=0;bar<21;bar++){
      const chord=[[38,57,61,64,66],[33,57,61,64,71],[40,56,59,62,66],[35,54,57,62,66]][bar%4];
      const at=bar*2;tone(at,note(chord[0]),1.95,.105);
      if(bar>0 && bar<20)for(const offset of [0,.75,1.5])tone(at+offset,48,.32,.16,3.6);
      for(const n of chord.slice(1))tone(at,note(n),1.97,.026);
      for(const [i,offset] of [0,.375,.75,1.25,1.625].entries()){
        const f=note(chord[[1,3,4,2,3][i]]+12);tone(at+offset,f,.49,.032);tone(at+offset+.1875,f,.36,.008)
      }
    }
    for(let i=0;i<9;i++){tone(5.68+i*4,790,.095,.043);tone(5.74+i*4,1185,.13,.024)}
    for(let i=0;i<music.length;i+=1024){
      const data=music.slice(i,i+1024);
      const a=new AudioData({format:"f32",sampleRate:rate,numberOfFrames:data.length,numberOfChannels:1,timestamp:Math.round(i*1e6/rate),data});
      audio.encode(a);a.close();
      if(audio.encodeQueueSize>40)await new Promise(r=>setTimeout(r,10));
      if(failure)throw failure;
    }
    await audio.flush();audio.close();
    for(let i=0;i<seconds*fps;i++){
      frame(i/fps);
      const v=new VideoFrame(canvas,{timestamp:Math.round(i*1e6/fps),duration:Math.round(1e6/fps)});
      enc.encode(v,{keyFrame:i%48===0||i%96===72});v.close();
      while(enc.encodeQueueSize>10)await new Promise(r=>setTimeout(r,8));
      if(failure)throw failure;
      if(i%96===0)console.log(i/fps+"s");
    }
    await enc.flush();enc.close();mp4.finalize();
    const data=await new Promise(resolve=>{const r=new FileReader();r.onload=()=>resolve(r.result);r.readAsDataURL(new Blob([mp4.target.buffer]))});
    await window.save(dir+"bed.mp4",data);
  },{shots,out,dir});
}finally{await browser.close()}
