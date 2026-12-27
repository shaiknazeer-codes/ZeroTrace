import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { api, cookieName } from "../session";
import Refresh from "./refresh";
import Origin from "./origin";
import type {Run} from "./model";

type Target = {id:string; hostname:string; status:string};
const page = "/dashboard/assessments";
const notices = new Map([
  ["dns64", "Ownership check paused. Translated IPv6 addresses did not match the IPv4 records. Check the API network's DNS settings and retry. Keep your verification file or TXT record in place."],
  ["destination", "The hostname did not resolve to an allowed public destination. Check its DNS records."],
  ["proof", "Ownership proof did not match. Check the current file or TXT record in Website targets."],
  ["busy", "A review is already queued. Wait for it to finish before starting another."],
  ["403", "Check that ownership and authorization are still active in Website targets."],
  ["422", "Check the submitted details and try again."],
  ["429", "Hourly limit reached. Wait for the limit to reset before trying again."],
  ["503", "A required service is unavailable. Try again later."]
]);

async function finish(response: Response | null) {
  if (response?.ok) redirect(page);
  if (response?.status === 401) redirect("/login?notice=expired");
  const detail = await response?.json().then(body => body?.detail).catch(() => null);
  const code = detail === "Unmatched translated destination" ? "dns64"
    : ["No public destination", "Non-public destination"].includes(detail) ? "destination"
    : ["Ownership file missing or incorrect", "TXT record missing or incorrect"].includes(detail) ? "proof"
    : ["Already queued", "Target busy"].includes(detail) ? "busy"
    : String(response?.status || 503);
  redirect(page+"?notice="+code);
}
const fields = {
  trusted:"Certificate chain trusted", matches:"Certificate matches hostname",
  hsts:"Strict-Transport-Security present", csp:"Content-Security-Policy present",
  referrer:"Referrer-Policy present", nosniff:"X-Content-Type-Options present",
  secure:"All cookies declare Secure", http_only:"All cookies declare HttpOnly",
  same_site:"All cookies declare SameSite"
};

async function record(form:FormData) {
  "use server";
  const [id,hostname] = String(form.get("target")).split("|");
  if (!/^[a-f0-9-]{36}$/.test(id)) redirect(page);
  const body:Record<string,unknown> = {hostname};
  for (const key of ["observed","valid_from","valid_until","protocol"]) {
    if (form.get(key)) body[key] = form.get(key);
  }
  for (const key of Object.keys(fields)) {
    const value = form.get(key);
    if (value==="yes" || value==="no") body[key] = value==="yes";
  }
  const response = await api("targets/"+id+"/owner-reviews",{
    method:"POST",headers:{...await headers(),"Content-Type":"application/json"},
    body:JSON.stringify(body)
  });
  await finish(response);
}

async function headers() {
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) redirect("/login");
  return {Authorization:"Bearer "+token};
}

async function submit(form: FormData) {
  "use server";
  const id = String(form.get("id"));
  if (!/^[a-f0-9-]{36}$/.test(id)) redirect(page);
  const path = form.get("action")==="cancel" ? "scans/"+id+"/cancel" : "targets/"+id+"/simulations";
  const res = await api(path,{method:"POST",headers:await headers()});
  await finish(res);
}

const active = (run:Run) => ["queued","running"].includes(run.status);

export default async function Assessments({notice}:{notice?:string}) {
  const options = {headers:await headers()};
  const [history,sites] = await Promise.all([api("scans",options),api("targets",options)]);
  if (!history?.ok || !sites?.ok) return <p>Assessment history unavailable.</p>;
  const runs:Run[] = await history.json();
  const targets:Target[] = (await sites.json()).filter((t:Target)=>t.status==="authorized");
  return <section className="space-y-6 pb-16">
    <div className="rounded-3xl border border-white/15 bg-slate-950/40 p-6">
      <p className="font-mono text-xs tracking-widest text-teal-200">OWNER REPORT · LIVE COLLECTION OFF</p>
      <h2 className="my-3 text-2xl font-semibold">Review existing HTTPS records</h2>
      <p className="max-w-2xl text-sm leading-6 text-slate-300">Use one response from your own records. Leave unknown fields blank, including cookie questions if no cookies were set. ZeroTrace rechecks ownership but does not independently validate these observations.</p>
      {!!targets.length && <details className="mt-4">
        <summary className="cursor-pointer text-teal-200">Enter observations</summary>
        <form action={record} className="mt-5 grid gap-4 text-sm sm:grid-cols-2">
          <label className="min-w-0">Authorized hostname<select className="field bg-slate-900!" name="target">
            {targets.map(t=><option key={t.id} value={t.id+"|"+t.hostname}>{t.hostname}</option>)}
          </select></label>
          <label>Observation date (UTC)<input required type="date" name="observed" className="field"/></label>
          <label>Certificate valid from<input type="date" name="valid_from" className="field"/></label>
          <label>Certificate valid until<input type="date" name="valid_until" className="field"/></label>
          <label>Negotiated protocol<select className="field bg-slate-900!" name="protocol">
            <option value="">Unknown</option>
            {["TLSv1.3","TLSv1.2","TLSv1.1","TLSv1"].map(v=><option key={v}>{v}</option>)}
          </select></label>
          {Object.entries(fields).map(([name,label])=><label key={name}>{label}
            <select className="field bg-slate-900!" name={name}>
              <option value="">Unknown</option><option value="yes">Yes</option><option value="no">No</option>
            </select>
          </label>)}
          <button className="rounded-xl bg-teal-300 p-3 font-semibold text-slate-950">Save owner report</button>
        </form>
      </details>}
    </div>
    <div className="rounded-3xl border border-teal-200/20 bg-teal-300/5 p-6">
      <p className="font-mono text-xs tracking-widest text-teal-200">OFFLINE SIMULATION</p>
      <h2 className="my-3 text-2xl font-semibold">Review a sample response</h2>
      <p className="max-w-2xl text-sm leading-6 text-slate-300">ZeroTrace rechecks your DNS record or HTTPS ownership file, then evaluates a fixed local example. Results describe the sample only.</p>
      {targets.length ? <form action={submit} className="mt-5 flex flex-wrap gap-3">
        <select aria-label="Authorized workspace target" className="min-w-0 max-w-full rounded-xl bg-slate-900 p-3" name="id">
          {targets.map(t=><option key={t.id} value={t.id}>{t.hostname}</option>)}
        </select>
        <button name="action" value="start" className="cursor-pointer rounded-xl bg-teal-300 px-5 py-3 font-semibold text-slate-950">Run sample</button>
      </form> : <a className="mt-4 inline-block text-teal-300" href="/dashboard/targets">Verify and authorize a target →</a>}
      {notice && <p role="alert" className="mt-3 text-amber-200">{notices.get(notice) ?? "Request unsuccessful. Check ownership, authorization and existing jobs."}</p>}
    </div>
    <header className="flex flex-wrap justify-between gap-3"><h2 className="text-xl font-semibold">Review history</h2>{runs.some(active) && <Refresh/>}</header>
    {!runs.length && <p className="text-slate-400">No reviews yet.</p>}
    {runs.map(r=><article key={r.id} className="rounded-2xl border border-white/15 bg-slate-950/40 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="break-all font-semibold"><Origin source={r.source}/> {r.hostname}</h3>
        <span className="rounded-full bg-white/10 px-3 py-1 text-sm capitalize">{r.status}</span>
      </div>
      <p className="my-3 text-xs text-slate-400">{new Date(r.created_at).toUTCString()} · {r.ruleset}</p>
      {r.reason && <p className="text-amber-200">{r.reason}</p>}
      {active(r) && <form action={submit} className="flex items-center gap-4">
        <input type="hidden" name="id" value={r.id}/>
        <progress aria-label="Simulation in progress" className="flex-1 accent-teal-300"/>
        <button className="cursor-pointer text-rose-300" name="action" value="cancel">Cancel</button>
      </form>}
      {r.checks.length>0 && <details>
        <summary className="cursor-pointer text-teal-200">{r.coverage!==null ? r.coverage+"% coverage" : r.checks.length+" imported entries"} · {r.checks.filter(c=>c.outcome==="observed").length} observations · {r.checks.filter(c=>c.outcome==="inconclusive").length} inconclusive</summary>
        {r.checks.map(c=><div key={c.rule} className="mt-4 flex flex-wrap justify-between gap-2 border-t border-white/10 pt-4 text-sm">
          <div><p>{c.rule} · {c.label}</p><p className="mt-1 text-slate-400">{c.evidence}</p></div>
          <span className={c.severity ? "text-amber-200":"text-slate-300"}>{c.outcome} {c.severity && "· "+c.severity}</span>
        </div>)}
      </details>}
    </article>)}
  </section>;
}
