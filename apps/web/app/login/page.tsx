import Theme from "../theme";
import Brand from "../brand";
import Sculpture from "../sculpture";
import { authenticate } from "../actions";
import Password from "./password";

const messages: Record<string,string> = {
  confirm: "Check your email to confirm your address, then sign in.",
  offline: "Workspace access unavailable. Check the service configuration or contact your administrator.",
  invalid: "Check your email and password. Confirm your email before signing in.",
  limit: "Too many attempts. Please try again later.",
  expired: "Your session expired. Sign in again.",
  local: "Browser session cleared. Server sign-out could not be confirmed."
};

export default async function Login({searchParams}: {
  searchParams: Promise<{mode?: string; notice?: string}>
}) {
  const {mode,notice} = await searchParams;
  const register = mode === "register";
  return <main className="public auth">
    <aside><Sculpture/></aside>
    <section>
      <div className="theme-row"><Brand/><Theme/></div>
      <h1 className="mt-10 text-3xl font-semibold tracking-tight">{register ? "Create your account" : "Welcome back"}</h1>
      <p className="mt-2 text-sm text-slate-300">{register ? "Your workspace opens on first sign-in." : "Sign in to your security workspace."}</p>
      {notice && Object.hasOwn(messages,notice) && <p role="status" className="mt-5 rounded-xl bg-teal-300/10 p-4 text-sm text-teal-100">{messages[notice]}</p>}
      <form action={authenticate} className="my-7 grid gap-5">
        <input type="hidden" name="mode" value={register ? "register" : "login"}/>
        <label>Email<input required className="field" type="email" autoComplete="email" name="email" maxLength={320}/></label>
        <Password key={mode} register={register}/>
        <button className="cursor-pointer rounded-xl bg-teal-300 p-3 font-semibold text-slate-950 hover:bg-teal-200">{register ? "Create account" : "Sign in"} →</button>
      </form>
      <a className="text-sm text-teal-300 hover:underline" href={register ? "/login" : "/login?mode=register"}>{register ? "Already registered? Sign in" : "Create an account"}</a>
    </section>
  </main>;
}
