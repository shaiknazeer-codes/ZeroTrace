"use client";

import {useState} from "react";
import {Eye, EyeOff} from "lucide-react";

export default function Password({register}:{register:boolean}) {
  const [visible,setVisible]=useState(false);
  const [hint,setHint]=useState("");
  const Icon=visible ? EyeOff : Eye;
  return <div>
    <label htmlFor="password">Password</label>
    <div className="relative mt-2">
      <input id="password" name="password" required type={visible?"text":"password"}
        className="field mt-0! pr-14!" minLength={register?15:1} maxLength={1024}
        autoComplete={register?"new-password":"current-password"} spellCheck={false} autoCapitalize="none"
        aria-describedby={register?"strength":undefined}
        onInput={e=>{
          if(!register)return;
          const el=e.currentTarget;
          const chars=Array.from(el.value);
          const message=chars.length<15 ? "Use at least 15 characters." :
            new Set(el.value.trim().toLowerCase()).size<5 ? "Use a less repetitive passphrase." : "";
          el.setCustomValidity(message);
          setHint(!chars.length?"":message || "Password requirements met.");
        }}/>
      <button type="button" aria-label={visible?"Hide password":"Show password"}
        className="absolute inset-y-0 right-0 grid w-12 cursor-pointer place-items-center rounded-xl hover:bg-teal-400/10 focus-visible:outline-2"
        onClick={()=>setVisible(v=>!v)}><Icon size={19} aria-hidden="true"/></button>
    </div>
    {register && <p id="strength" aria-live="polite" className="mt-2 text-sm opacity-85">
      {hint || "Use at least 15 characters. Try four unrelated words."}
    </p>}
  </div>;
}
