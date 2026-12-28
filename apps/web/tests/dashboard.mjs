import test from "node:test";
import assert from "node:assert/strict";
import {compare, findings, compatible,measure} from "../app/dashboard/model.ts";

test("score requires sufficient checklist evidence and stays independent of edits",()=>{
  const record={...run,source:"owner",status:"partial",checks:Array.from({length:9},(_,i)=>
    ({outcome:i<5?"pass":i===5?"observed":"inconclusive"}))};
  assert.equal(measure(record).score,56);
  assert.equal(measure({...record,source:"import"}).score,null);
  assert.equal(measure({...record,status:"failed"}).score,null);
  assert.equal(measure({...record,remediation:{}}).score,56);
  record.checks[5].outcome="inconclusive";
  assert.equal(measure(record).score,null);
});

const observation={rule:"A",label:"Example policy",severity:"medium",outcome:"observed",evidence:"First"};
const run={id:"one",target_id:"a",hostname:"demo.invalid",source:"import",ruleset:"zerotrace-1",
  remediation:{A:"resolved"}, checks:[observation,{rule:"B",outcome:"inconclusive"},{rule:"C",outcome:"inventory"}]};

test("filtering counts only observations and respects workflow",()=>{
  assert.equal(findings([run]).length,1);
  assert.equal(findings([run],"medium","resolved","POLICY").length,1);
  assert.equal(findings([run],"medium","open").length,0);
  assert.equal(findings([run],"critical").length,0);
});

test("weakness filters combine with search and workflow",()=>{
  const sql={...observation,category:{cwe:"CWE-89",name:"SQL injection",basis:"declared"}};
  const xss={...observation,rule:"B",category:{cwe:"CWE-79",name:"Stored cross-site scripting",basis:"title"}};
  const records=[{...run,checks:[sql,xss]}];
  assert.equal(findings(records,"medium","resolved","sqli","CWE-89").length,1);
  assert.equal(findings(records,"","open","XSS","CWE-79").length,1);
  assert.equal(findings(records,"","","CWE-79","CWE-89").length,0);
  assert.equal(compare(run,{...run,id:"two",checks:[sql]})[0].change,"Changed");
});

test("comparison preserves uncertainty and separates sources",()=>{
  const next={...run,id:"two",checks:[{...observation,severity:"low"},{rule:"D",outcome:"pass"}]};
  assert.deepEqual(compare(run,next).map(r=>r.change),["Changed","Absent","Absent","Added"]);
  for(const patch of [{id:"one"},{ruleset:"other"},{target_id:"b"},{source:"fixture"},{checks:[]}])
    assert.equal(compatible(run,{...next,...patch}),false);
});
