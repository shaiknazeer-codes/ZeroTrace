import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { api, cookieName } from "../session";

type Target = {
  proof_method:"file"|"dns"; id:string; hostname:string; challenge:string; challenge_until:string;
  verified_until:string|null; status:string;
};

async function change(form: FormData) {
  "use server";
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) redirect("/login");
  const op = String(form.get("op"));
  const id = String(form.get("id"));
  const hostname = String(form.get("hostname")).trim();
  if (op !== "register" && (!/^[a-f0-9-]{36}$/.test(id) ||
      !["renew","renew-file","verify","authorize","revoke"].includes(op))) redirect("/dashboard/targets");
  const payload = op === "register" ? {hostname} : op === "authorize" ?
    {hostname, consent:form.get("consent")==="on"} : undefined;
  const res = await api(op === "register" ? "targets" : "targets/"+id+"/"+op, {
    method:"POST", headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
    body:JSON.stringify(payload)
  });
  if (res?.status === 401) redirect("/login?notice=expired");
  if (res?.ok) redirect("/dashboard/targets");
  redirect("/dashboard/targets?notice="+(res?.status || 503));
}

const messages: Record<string,string> = {
  "403":"Check your membership and exact-host consent.",
  "404":"Target unavailable.",
  "409":"Already registered, challenge expired or proof missing. Check the exact file contents or DNS record.",
  "422":"Use a hostname with public addresses only. Omit URLs, paths and ports.",
  "429":"Hourly limit reached. Please try again later.",
  "503":"Service or verification endpoint unavailable. Check public HTTPS access and try again."
};
const button = "cursor-pointer rounded-xl border border-teal-200/40 px-4 py-2 text-sm text-teal-200 hover:bg-teal-300/10";

export default async function Targets({notice}:{notice?:string}) {
  const token = (await cookies()).get(cookieName)?.value;
  const result = await api("targets",{headers:{Authorization:"Bearer "+token}});
  if (!result?.ok) return <p>Targets unavailable. Refresh to try again.</p>;
  const rows:Target[] = await result.json();
  return <div className="grid min-w-0 gap-6 pb-16">
    <section className="min-w-0 rounded-3xl border border-teal-300/20 bg-teal-300/5 p-6">
      <h2 className="text-2xl font-semibold">Website targets</h2>
      <p className="my-3 text-sm text-slate-300">Register each hostname separately. Verify with DNS or a public HTTPS file. Live scanning is disabled.</p>
      <form action={change} className="flex flex-col gap-3 sm:flex-row">
        <input type="hidden" name="op" value="register"/>
        <input required name="hostname" aria-label="Exact hostname" placeholder="app.example.com" maxLength={242}
          className="min-w-0 flex-1 rounded-xl border border-white/20 bg-black/20 px-4 py-3"/>
        <button className={button}>+ Register hostname</button>
      </form>
      {notice && <p role="status" className="mt-4 break-words text-amber-200">{/^\d{3}$/.test(notice) && messages[notice] || messages["503"]}</p>}
    </section>
    {!rows.length && <p className="text-slate-400">Register a hostname to choose a verification method.</p>}
    {rows.map(t => <article key={t.id} className="min-w-0 rounded-3xl border border-white/15 bg-slate-950/40 p-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="break-all text-xl font-semibold">{t.hostname}</h3>
        <span className="rounded-full bg-white/10 px-3 py-1 text-sm capitalize">{t.status}</span>
      </header>
      <p className="mt-4 text-sm text-slate-300">{t.verified_until ? "Verification ends" : "Challenge ends"} · {new Date(t.verified_until || t.challenge_until).toUTCString()}</p>
      {t.status !== "expired" && <div className="my-5 grid gap-2 rounded-xl bg-black/25 p-4 text-sm">
        {t.proof_method==="file" ? <>
          <p>Save this exact line as <code className="break-all">public/.well-known/zerotrace-verification.txt</code> in your Next.js project and redeploy.</p>
          <code className="select-all break-all text-teal-200">{t.challenge}</code>
          <a className="w-fit text-teal-200 underline" download="zerotrace-verification.txt"
            href={"data:text/plain;charset=utf-8,"+encodeURIComponent(t.challenge)}>Download verification file</a>
          <p>Keep the file publicly available without redirects or sign-in. ZeroTrace checks it again when you grant access or start a review.</p>
          <code className="break-all text-slate-300">https://{t.hostname}/.well-known/zerotrace-verification.txt</code>
        </> : <>
        <p>Publish this TXT record and keep it in DNS.</p>
        <code className="select-all break-all text-teal-200">_zerotrace.{t.hostname}</code>
        <code className="select-all break-all text-slate-300">{t.challenge}</code>
        </>}
      </div>}
      {t.status==="authorized" && <a href="/dashboard/monitoring" className="block mt-5 text-teal-200">Open availability monitoring &rarr;</a>}
      <form action={change} className="mt-4 flex flex-wrap items-center gap-4">
        <input type="hidden" name="id" value={t.id}/>
        <input type="hidden" name="hostname" value={t.hostname}/>
        {t.status==="pending" && <button className={button} name="op" value="verify">{t.proof_method==="file" ? "Verify file" : "Verify DNS"}</button>}
        {["verified","revoked"].includes(t.status) && <>
          <label className="w-full break-words text-sm"><input required name="consent" type="checkbox"/> I have permission and authorize future non-destructive HTTPS assessments of {t.hostname} only, until verification expires or I revoke access.</label>
          <button className={button} name="op" value="authorize">Grant authorization</button>
        </>}
        {t.status==="authorized" ?
          <button className="cursor-pointer rounded-xl border border-rose-300/40 px-4 py-2 text-rose-200" name="op" value="revoke">Revoke authorization</button> :
          <>
            <button formNoValidate className={button} name="op" value="renew-file">{t.proof_method==="file" ? "Replace file challenge" : "Use file verification"}</button>
            <button formNoValidate className={button} name="op" value="renew">{t.proof_method==="file" ? "Use DNS verification" : "Replace TXT challenge"}</button>
            <p className="text-xs text-slate-400">Changing methods or replacing a challenge resets verification and issues a new token.</p>
          </>}
      </form>
    </article>)}
  </div>;
}
