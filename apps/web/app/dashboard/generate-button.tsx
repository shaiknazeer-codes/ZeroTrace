"use client";

import {useFormStatus} from "react-dom";

export default function GenerateButton({dependencies}:{dependencies:boolean}){
  const {pending}=useFormStatus();
  return <button disabled={pending} className="rounded-xl bg-teal-300 px-5 py-3 text-sm font-semibold text-slate-950">
    {pending?"Reviewing…":dependencies?"Check OSV":"Generate guidance"}
  </button>;
}
