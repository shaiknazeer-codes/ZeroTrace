"use client";

import {Moon, Sun} from "lucide-react";

export default function Theme(){
  function toggle(){
    const root=document.documentElement;
    const current=root.dataset.theme;
    const dark=current==="dark" || (current==="system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    const value=dark?"light":"dark";
    root.dataset.theme=value;
    document.cookie="zt_theme="+value+"; Path=/; Max-Age=31536000; SameSite=Lax"+
      (location.protocol==="https:"?"; Secure":"");
  }

  return <button type="button" className="theme-switch" onClick={toggle} title="Toggle light and dark mode">
    <span className="to-dark"><Moon size={18} aria-hidden="true"/><span className="sr-only">Switch to dark mode</span></span>
    <span className="to-light"><Sun size={19} aria-hidden="true"/><span className="sr-only">Switch to light mode</span></span>
  </button>;
}
