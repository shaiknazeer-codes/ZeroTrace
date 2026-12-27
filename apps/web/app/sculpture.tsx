"use client";
import {useEffect,useRef} from "react";
import {gsap} from "gsap";
import {ScrollTrigger} from "gsap/ScrollTrigger";

function draw(canvas:HTMLCanvasElement){
  const ctx=canvas.getContext("2d");
  if(!ctx) return;
  ctx.clearRect(0,0,1400,1400);
  ctx.save();
  ctx.translate(720,1240);
  ctx.scale(1,.16);
  const shadow=ctx.createRadialGradient(0,0,0,0,0,520);
  shadow.addColorStop(0,"#183ddd48");
  shadow.addColorStop(1,"#294aff00");
  ctx.fillStyle=shadow;
  ctx.fillRect(-520,-520,1040,1040);
  ctx.restore();

  const shield=new Path2D("M-26 -487 Q0 -503 26 -487 Q220 -370 443 -339 Q477 -334 477 -296 L477 -70 Q477 291 27 535 Q0 550 -27 535 Q-477 291 -477 -70 L-477 -296 Q-477 -334 -443 -339 Q-220 -370 -26 -487Z");
  const tick=new Path2D("M-191 -3 L-58 132 L209 -147");
  for(let layer=2;layer>=0;layer--){
    ctx.save();
    ctx.translate(564+layer*136,620+layer*44);
    ctx.transform(.82,-.23,0,.92,0,0);
    const edge=ctx.createLinearGradient(0,-490,0,540);
    const face=ctx.createLinearGradient(-380,-380,300,420);
    const rim=ctx.createLinearGradient(0,-480,0,515);
    const edgeColors=layer?["#82afff","#f0ffff","#467aff","#daeaff","#5578fc"]:["#153cf0","#90dfff","#173ef1","#050a89","#447fff"];
    const faceColors=layer?["#f7fdff","#a6caff","#f0fcff","#88acff","#deeaff"]:["#a3efff","#548bff","#2852ff","#1025d7","#080780"];
    edgeColors.forEach((color,i)=>edge.addColorStop(i/4,color));
    faceColors.forEach((color,i)=>face.addColorStop(i/4,color));
    rim.addColorStop(0,"#fff");rim.addColorStop(.5,"#91e6ff");rim.addColorStop(1,"#457aff");
    ctx.lineJoin="round";
    ctx.lineWidth=4;
    ctx.strokeStyle=edge;
    ctx.globalAlpha=layer ? .25 : 1;
    for(let offset=layer?16:42;offset>0;offset-=2){
      ctx.save();
      ctx.translate(offset,offset*.53);
      ctx.stroke(shield);
      ctx.restore();
    }
    ctx.globalAlpha=layer ? .72 : 1;
    ctx.fillStyle=face;
    ctx.fill(shield);
    ctx.strokeStyle=rim;
    ctx.lineWidth=7;
    ctx.stroke(shield);
    ctx.scale(.946,.946);
    ctx.lineWidth=3;
    ctx.strokeStyle="#ffffff87";
    ctx.stroke(shield);
    ctx.clip(shield);
    ctx.fillStyle="#ffffff13";
    ctx.fillRect(-480,-510,480,1100);
    ctx.fillStyle="#ffffff14";
    ctx.fill(new Path2D("M-480 -510 H480 V-315 L-480 182 Z"));
    if(!layer){
      ctx.lineWidth=99;
      ctx.lineCap="round";
      ctx.shadowColor="#00149390";
      ctx.shadowBlur=35;
      ctx.shadowOffsetY=30;
      ctx.strokeStyle="#a4caff";
      ctx.stroke(tick);
      ctx.shadowColor="transparent";
      ctx.translate(-6,-10);
      ctx.strokeStyle="#fff";
      ctx.stroke(tick);
    }
    ctx.restore();
  }
}

export default function Sculpture(){
  const ref=useRef<HTMLCanvasElement>(null);
  useEffect(()=>{
    const el=ref.current!;
    draw(el);
    gsap.registerPlugin(ScrollTrigger);
    const motion=gsap.matchMedia();
    motion.add("(prefers-reduced-motion: no-preference)",()=>{
      gsap.from(el,{scale:.95,y:28,rotation:-4,duration:1.4,ease:"power3.out"});
      gsap.from(".intro-line",{y:24,opacity:0,stagger:.075,duration:.72,ease:"power3.out"});
      gsap.to(el.parentElement,{yPercent:9,rotate:3,scrollTrigger:{trigger:el,start:"top top",end:"bottom top",scrub:.8}});
      gsap.utils.toArray<HTMLElement>(".reveal").forEach(node=>{
        gsap.from(node,{y:26,opacity:0,duration:.65,ease:"power2.out",
          scrollTrigger:{trigger:node,start:"top 96%",once:true}});
      });
    });
    return ()=>motion.revert();
  },[]);
  return <div className="sculpt" aria-hidden="true"><div><canvas ref={ref} width={1400} height={1400}/></div></div>;
}