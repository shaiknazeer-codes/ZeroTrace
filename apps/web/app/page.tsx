import Theme from "./theme";
import {ArrowDown,ArrowUpRight,ArrowRight,ScanLine,Files,Globe2} from "lucide-react";
import Tour from "./tour";
import Brand from "./brand";
import Sculpture from "./sculpture";

const steps=[
  [Globe2,"Verify your website","Prove control with a DNS record or a public verification file. Grant and revoke permission for each hostname."],
  [ScanLine,"Review the evidence","Import security reports and CycloneDX inventories, or enter your own observations. Filter findings by severity and source."],
  [Files,"Track what changes","Compare assessments, update remediation status and download a PDF or JSON report with evidence and recommendations."]
] as const;
export default function Home(){
  const demo = process.env.VERCEL === "1" || process.env.ZT_TOUR_ONLY === "true";
  return <main className="public home">
    <header className="mast wrap"><Brand/>
      <nav><a href="#workflow">How it works</a><a href="#tour">Watch tour</a><a href="#questions">FAQ</a></nav>
      <div className="theme-row"><Theme/>{demo ? <button disabled className="pill dark opacity-70">Sign in unavailable</button> : <a className="pill dark" href="/login">Sign in <ArrowUpRight size={17}/></a>}</div>
    </header>
    <section className="hero wrap">
      <div className="copy">
        <p className="eyebrow intro-line"><span/>Website security workspace</p>
        <h1 className="intro-line">See what<br/>needs <em>fixing.</em></h1>
        <p className="lead intro-line">Bring security findings, evidence and fixes together in one workspace for the websites you own.</p>
        <div className="actions intro-line">
          <a className="pill blue" href={demo?"#tour":"/login?mode=register"}>{demo?"Watch demo":"Get started"} <ArrowRight size={19}/></a>
          <a href="#workflow">How it works <ArrowDown size={17}/></a>
        </div>
      </div>
      <div className="art"><Sculpture/></div>
    </section>
    <section id="workflow" className="wrap steps">
      <div className="chapter"><span>01 / Workflow</span><span>Ownership &nbsp; → &nbsp; Evidence &nbsp; → &nbsp; Action</span></div>
      <h2 className="reveal">From evidence to action.</h2>
      <div className="stepgrid">{steps.map(([Icon,title,text],i)=><article className="reveal" key={title}>
        <div><Icon size={30} strokeWidth={1.6}/><span>0{i+1}</span></div><h3>{title}</h3><p>{text}</p></article>)}</div>
    </section>
    <Tour/>
    <section id="questions" className="wrap faq">
      <div className="chapter">03 / FAQ</div>
      <div className="faqbody"><h2 className="reveal">Questions.</h2>
        <div>{[
          ["Does ZeroTrace scan my site?","Live automated scanning is not implemented. With permission, ZeroTrace can verify your ownership file and monitor HTTPS availability and certificate expiry. Sample assessments use simulated data, clearly separated from your own evidence."],
          ["Can I verify a Vercel site?","Yes. In Targets, choose file verification and deploy the downloaded file at /.well-known/zerotrace-verification.txt on the exact hostname. Keep it publicly accessible."],
          ["How are AI insights handled?","When enabled, AI explains existing findings and suggests fixes. Hypotheses are labeled separately and cannot change your assessment results."]
        ].map(([q,a])=><details key={q}><summary>{q}</summary><p>{a}</p></details>)}</div>
      </div>
    </section>
    <footer className="wrap mast"><Brand/>{demo ? <span>Demo only · Accounts unavailable</span> : <a className="pill blue" href="/login?mode=register">Create account <ArrowUpRight size={18}/></a>}</footer>
  </main>
}
