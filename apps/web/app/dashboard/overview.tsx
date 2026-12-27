import { cookies } from "next/headers";
import { api,cookieName } from "../session";
import Board from "./board";

export default async function Overview() {
  const options={headers:{Authorization:"Bearer "+(await cookies()).get(cookieName)?.value}};
  const [runs,sites]=await Promise.all([api("scans",options),api("targets",options)]);
  if (!runs?.ok || !sites?.ok) return <p role="alert">Workspace records are unavailable. Refresh to retry.</p>;
  return <Board runs={await runs.json()} targets={(await sites.json())
    .filter((t:{status:string})=>t.status==="authorized")
    .map(({id,hostname}:{id:string;hostname:string})=>({id,hostname}))}/>;
}
