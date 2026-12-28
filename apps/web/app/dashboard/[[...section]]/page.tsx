import Security from "../security";
import {cookies} from "next/headers";
import {api,cookieName} from "../../session";
import Theme from "../../theme";
import Brand from "../../brand";
import {ShieldCheck,LayoutGrid,Globe2,ClipboardList,Sparkles,Boxes,Files,Activity,LogOut,Radio,CalendarCheck} from "lucide-react";

const menu=[
  ["","Overview",LayoutGrid],["targets","Targets",Globe2],["assessments","Assessments",ClipboardList],["monitoring","Monitoring",Radio],
  ["security","OWASP & activity",ShieldCheck],["reviews","Reviews",CalendarCheck],["insights","AI insights",Sparkles],["dependencies","Dependencies",Boxes],["reports","Reports",Files],["activity","Activity",Activity]
] as const;
import { notFound } from "next/navigation";
import Reviews from "../reviews";
import Monitoring from "../monitor";
import Targets from "../targets";
import Assessments from "../assessments";
import Overview from "../overview";
import Intelligence from "../intelligence";
import Reports from "../reports";
import { workspace } from "../../session";
import { logout } from "../../actions";

const labels: Record<string,string> = {
  "target.registered":"Registered", "challenge.renewed":"New challenge",
  "ownership.verified":"Verified", "ownership.failed":"Ownership check failed",
  "authorization.granted":"Authorized", "authorization.revoked":"Revoked",
  "workspace.created": "Workspace created", login: "Signed in", logout: "Signed out"
};

export default async function Dashboard({params,searchParams}: {params: Promise<{section?:string[]}>, searchParams:Promise<{notice?:string;record?:string;report?:string}>}) {
  const {section} = await params;
  const reviews = section?.join("/")==="reviews";
  const monitoring = section?.join("/") === "monitoring";
  const targets = section?.join("/") === "targets";
  const assessments = section?.join("/") === "assessments";
  const dependencies = section?.join("/") === "dependencies";
  const insights = section?.join("/") === "insights";
  const activity = section?.join("/") === "activity";
  const reports = section?.join("/") === "reports";
  const security=section?.join("/")==="security";
  if (section && !security && !reviews && !monitoring && !targets && !assessments && !insights && !dependencies && !activity && !reports) notFound();
  const data = await workspace();
  const response=security?await api("security",{headers:{Authorization:"Bearer "+(await cookies()).get(cookieName)?.value}}):null;
  const current=section?.[0] || "";
  return <main className="desk">
    <header>
      <Brand/>
      <nav aria-label="Workspace">
        {menu.map(([slug,label,Icon])=><a key={slug} aria-current={slug===current?"page":undefined}
          href={slug?"/dashboard/"+slug:"/dashboard"}><Icon size={18}/>{label}</a>)}
      </nav>
      <div className="theme-row"><Theme/><form action={logout}><button><LogOut size={16}/>Sign out</button></form></div>
    </header>
    <div className="surface">
      <div className="deskhead">
        <div><p>{data.workspace.name}</p><h1>{menu.find(([slug])=>slug===current)?.[1]}</h1></div>
        <span>{data.email}</span>
      </div>
    {security ? response?.ok ? <Security data={await response.json()}/> : <p>Activity unavailable. Refresh to retry.</p> : reviews ? <Reviews notice={(await searchParams).notice}/> : monitoring ? <Monitoring notice={(await searchParams).notice}/> : reports ? <Reports params={await searchParams}/> : insights || dependencies ? <Intelligence dependencies={dependencies} params={await searchParams}/> :
      assessments ? <Assessments notice={(await searchParams).notice}/> : targets ? <Targets notice={(await searchParams).notice}/> : <div className="pb-12">
      {!section && <Overview/>}
      <section className="rounded-3xl border border-white/15 bg-slate-950/40 p-6">
        <h2 className="mb-6 text-xl font-semibold">{section ? "Workspace activity" : "Recent activity"}</h2>
        {data.events.slice(0,section ? 20 : 4).map(event =>
          <div key={event.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-white/10 py-4 text-sm">
            <span className="break-all"><span className="mr-3 text-teal-300">●</span>{labels[event.action]} {event.hostname}</span>
            <time className="font-mono text-xs text-slate-400">{new Date(event.occurred_at).toISOString().slice(0,16).replace("T"," ")} UTC</time>
          </div>)}
        {!section && <a href="/dashboard/activity" className="mt-5 inline-block text-sm text-teal-300">View activity →</a>}
      </section>
    </div>}
    </div>
  </main>;
}
