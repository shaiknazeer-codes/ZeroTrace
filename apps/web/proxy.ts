import {NextRequest, NextResponse} from "next/server";

// Browsers post only to Next.js. FastAPI receives bearer credentials server-to-server.
export function proxy(request: NextRequest) {
  const demo = process.env.VERCEL === "1" || process.env.ZT_TOUR_ONLY === "true";
  if(demo){
    if(!["GET","HEAD"].includes(request.method)) return new NextResponse(null,{status:405});
    if(!["/","/tour-poster.jpg","/zerotrace-tour.mp4","/tour.vtt","/favicon.ico"].includes(request.nextUrl.pathname))
      return new NextResponse(null,{status:404});
  }
  const production = demo || process.env.ZT_PRODUCTION === "true";
  const configured = process.env.PUBLIC_ORIGIN;
  const host = request.headers.get("host");
  const origin = configured || "http://"+host;
  if (!demo && production && (!configured || !/^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(configured)
      || process.env.SECURE_COOKIE !== "true")) {
    return new NextResponse("Configuration unavailable",{status:503});
  }
  if (!host || (!demo && (configured ? new URL(origin).host!==host :
      !/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host)))) {
    return new NextResponse(null,{status:403});
  }
  if (!["GET","HEAD"].includes(request.method)) {
    if(request.method!=="POST" || request.headers.get("origin")!==origin ||
       ["cross-site","same-site"].includes(request.headers.get("sec-fetch-site")||"")) {
      return new NextResponse(null,{status:403});
    }
    if(Number(request.headers.get("content-length"))>327680) return new NextResponse(null,{status:413});
  }
  const nonce=Buffer.from(crypto.randomUUID()).toString("base64");
  const csp = "default-src 'self'; script-src 'self' 'nonce-"+nonce+"' 'strict-dynamic'; "+
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "+
    "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
  const headers=new Headers(request.headers);
  headers.set("content-security-policy",csp);
  headers.set("x-forwarded-host",host);
  headers.set("x-forwarded-proto",production?"https":"http");
  const res=NextResponse.next({request:{headers}});
  res.headers.set("Content-Security-Policy",csp);
  res.headers.set("X-Content-Type-Options","nosniff");
  res.headers.set("X-Frame-Options","DENY");
  res.headers.set("Referrer-Policy","no-referrer");
  res.headers.set("Permissions-Policy","camera=(), microphone=(), geolocation=()");
  res.headers.set("Cache-Control","private, no-store");
  if(production) res.headers.set("Strict-Transport-Security","max-age=31536000");
  return res;
}

export const config={matcher:["/((?!_next/static|_next/image).*)"]};
