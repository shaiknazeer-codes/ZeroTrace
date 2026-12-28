export type Check = {rule:string; label:string; outcome:string; severity:string|null; evidence:string;
  category?:{cwe:"CWE-89"|"CWE-79";name:string;basis:"declared"|"title"};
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
export function measure(run:Run){
  const count=(value:string)=>run.checks.filter(c=>c.outcome===value).length;
  const observed=count("observed"), passed=count("pass"), unknown=count("inconclusive");
  const eligible=run.source!=="import" && ["completed","partial"].includes(run.status) &&
    run.checks.length===9 && passed+observed>=6 && passed+observed+unknown===9;
  return {observed,passed,unknown,score:eligible?Math.round(100*passed/9):null};
}
export function status(run:Run,c:Check) {
  return Object.hasOwn(run.remediation,c.rule) ? run.remediation[c.rule] : "open";
}
export function findings(runs:Run[],severity="",workflow="",query="",cwe="") {
  const search = query.trim().toLowerCase();
  return runs.flatMap(run=>run.checks.filter(c=>
    c.outcome==="observed" && (!severity || c.severity===severity) &&
    (!workflow || status(run,c)===workflow) &&
    (!cwe || c.category?.cwe===cwe) &&
    [c.rule,c.label,run.hostname,c.category?.name,c.category?.cwe,
      c.category?.cwe==="CWE-79"?"xss":c.category?.cwe==="CWE-89"?"sqli":""]
      .join(" ").toLowerCase().includes(search)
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
      a.category?.cwe!==b.category?.cwe || a.category?.basis!==b.category?.basis ||
      a.severity!==b.severity || a.outcome!==b.outcome || a.label!==b.label ||
      a.evidence!==b.evidence ? "Changed" : "Same";
    return {rule,a,b,change};
  });
}
