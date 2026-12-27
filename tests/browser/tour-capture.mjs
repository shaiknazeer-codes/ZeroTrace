// Use only the private tests/browser/compose.yaml stack with synthetic data.
import {chromium} from "playwright-core";
import {mkdir,writeFile} from "node:fs/promises";
const base="http://127.0.0.1:3417",dir="artifacts/tour";
await mkdir(dir,{recursive:true});
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||"C:/Program Files/Google/Chrome/Application/chrome.exe"});
const p=await browser.newPage({viewport:{width:1140,height:870},deviceScaleFactor:1.6,colorScheme:"dark",reducedMotion:"reduce"});
p.setDefaultTimeout(12000);
await p.route("**/*",r=>new URL(r.request().url()).origin===base?r.continue():r.abort());
const visit=path=>p.goto(base+path,{waitUntil:"networkidle"});
const btn=name=>p.getByRole("button",{name});
const host="site.fixture.org", shots=[];
async function shot(name,focus,action){
  await focus.waitFor();
  await p.evaluate(async()=>{await document.fonts.ready;window.scrollTo(0,0);document.activeElement?.blur()});
  await p.mouse.move(1,1);
  const rect=await focus.boundingBox(),hit=await action.boundingBox();
  const size=await p.evaluate(()=>[document.documentElement.scrollWidth,document.documentElement.scrollHeight]);
  await p.screenshot({path:dir+"/"+name+".png",fullPage:true,animations:"disabled",
    style:".deskhead span{visibility:hidden} code{overflow-wrap:anywhere} .desk header{position:static}"});
  shots.push({name,rect,hit,size});
  console.log(name,rect,hit);
}
try{
  await visit("/");
  const shield=await p.locator("canvas").evaluate(c=>c.toDataURL());
  await writeFile(dir+"/shield.png",Buffer.from(shield.split(",")[1],"base64"));
  await visit("/login?mode=register");
  const pass=crypto.randomUUID(),email="demo-"+Date.now()+"@fixture.invalid";
  for(const kind of ["Create account","Sign in"]){
    await p.locator('[name=email]').fill(email);
    await p.locator('[name=password]').fill(pass);
    await btn(kind).click();
    if(kind==="Create account")await p.getByText("Check your email",{exact:false}).waitFor();
  }
  await p.getByText("Severity distribution").first().waitFor();
  await visit("/dashboard/targets");
  await p.getByLabel("Exact hostname").fill(host);
  await shot("register",p.locator(".surface section").first(),btn("Register hostname"));
  await btn("Register hostname").click();
  await btn("Verify DNS").waitFor();
  await p.locator("article code").last().evaluate(n=>n.textContent="zerotrace-verification=YOUR_UNIQUE_VALUE");
  await shot("verify",p.locator(".surface article"),btn("Verify DNS"));
  await btn("Verify DNS").click();
  await p.getByRole("checkbox").check();
  await p.locator("article code").last().evaluate(n=>n.textContent="zerotrace-verification=YOUR_UNIQUE_VALUE");
  await shot("authorize",p.locator(".surface article form").last(),btn("Grant authorization"));
  await btn("Grant authorization").click();
  await btn("Revoke authorization").waitFor();
  await visit("/dashboard");
  const form=p.getByText("Import a security report",{exact:false});
  await form.click();
  const report={format:"zerotrace-1",hostname:host,findings:[{id:"CFG-1",title:"HSTS missing",severity:"medium"}]};
  await p.locator('input[type=file]').setInputFiles({name:"security-report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(report))});
  await shot("import",p.locator("details[open]").first(),btn("Import JSON"));
  await btn("Import JSON").click();
  await p.getByText("Imported. Open History",{exact:false}).waitFor();
  await visit("/dashboard");
  const finding=p.getByText("HSTS missing",{exact:true}).first();
  await shot("finding",finding.locator("xpath=ancestor::summary"),finding);
  await finding.click();
  const link=p.getByText("Create report",{exact:false}).first();
  await shot("review",link.locator("xpath=ancestor::details[1]"),link);
  await link.click();
  const create=btn("Create report");
  await shot("create",create.locator("xpath=ancestor::section[1]"),create);
  await create.click();
  await p.getByText("How to verify the fix").waitFor();
  const fix=p.getByText("How to fix it");
  await shot("fix",fix.locator("xpath=ancestor::details[1]"),fix);
  const pdf=p.locator('a[download][href$="/pdf"]');
  await shot("export",pdf.locator("xpath=../.."),pdf);
  await writeFile(dir+"/shots.json",JSON.stringify(shots));
}finally{await browser.close()}
