export type Check = {rule:string; label:string; outcome:string; severity:string|null; evidence:string;
  package?:{name:string;ecosystem:string;version:string}|null};
export type Run = {
  id:string; target_id:string; hostname:string; status:string; created_at:string;
  coverage:number|null; checks:Check[]; reason:string|null; ruleset:string;
  source:"owner"|"fixture"|"import"; remediation:Record<string,string>;
  actor:string; file_sha256:string|null;
};
export const origins = {owner:"Owner supplied",fixture:"Synthetic fixture",import:"Imported"};
export const states = {open:"Open",in_progress:"In progress",resolved:"Resolved",accepted:"Risk accepted"};
export const levels = ["critical","high","medium","low","info"];
export function status(run:Run,c:Check) {
  return Object.hasOwn(run.remediation,c.rule) ? run.remediation[c.rule] : "open";
}
export function findings(runs:Run[],severity="",workflow="",query="") {
  const search = query.trim().toLowerCase();
  return runs.flatMap(run=>run.checks.filter(c=>
    c.outcome==="observed" && (!severity || c.severity===severity) &&
    (!workflow || status(run,c)===workflow) &&
    [c.rule,c.label,run.hostname].join(" ").toLowerCase().includes(search)
  ).map(c=>({run,c})));
}
export function compatible(a:Run,b:Run) {
  return a.id!==b.id && a.target_id===b.target_id && a.source===b.source &&
    a.ruleset===b.ruleset && !!a.checks.length && !!b.checks.length;
}
export function compare(before:Run,after:Run) {
  if (!compatible(before,after)) return [];
  const left = new Map(before.checks.map(c=>[c.rule,c]));
  const right = new Map(after.checks.map(c=>[c.rule,c]));
  return [...new Set([...left.keys(),...right.keys()])].map(rule=>{
    const a=left.get(rule), b=right.get(rule);
    const change = !a ? "Added" : !b ? "Absent" :
      a.severity!==b.severity || a.outcome!==b.outcome || a.label!==b.label ||
      a.evidence!==b.evidence ? "Changed" : "Same";
    return {rule,a,b,change};
  });
}
