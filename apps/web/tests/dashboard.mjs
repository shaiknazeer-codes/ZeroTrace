import test from "node:test";
import assert from "node:assert/strict";
import {compare, findings, compatible} from "../app/dashboard/model.ts";

const observation={rule:"A",label:"Example policy",severity:"medium",outcome:"observed",evidence:"First"};
const run={id:"one",target_id:"a",hostname:"demo.invalid",source:"import",ruleset:"zerotrace-1",
  remediation:{A:"resolved"}, checks:[observation,{rule:"B",outcome:"inconclusive"},{rule:"C",outcome:"inventory"}]};

test("filtering counts only observations and respects workflow",()=>{
  assert.equal(findings([run]).length,1);
  assert.equal(findings([run],"medium","resolved","POLICY").length,1);
  assert.equal(findings([run],"medium","open").length,0);
  assert.equal(findings([run],"critical").length,0);
});

test("comparison preserves uncertainty and separates sources",()=>{
  const next={...run,id:"two",checks:[{...observation,severity:"low"},{rule:"D",outcome:"pass"}]};
  assert.deepEqual(compare(run,next).map(r=>r.change),["Changed","Absent","Absent","Added"]);
  for(const patch of [{id:"one"},{ruleset:"other"},{target_id:"b"},{source:"fixture"},{checks:[]}])
    assert.equal(compatible(run,{...next,...patch}),false);
});
