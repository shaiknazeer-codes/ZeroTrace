"use client";
import {useFormStatus} from "react-dom";

export default function ReportButton(){
  const {pending}=useFormStatus();
  return <button disabled={pending} className="rounded-xl bg-teal-300 px-5 py-3 text-sm font-semibold text-slate-950">
    {pending?"Preparing…":"Create report"}
  </button>;
}
