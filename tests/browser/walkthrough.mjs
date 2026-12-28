import {chromium} from "playwright-core";
import assert from "node:assert/strict";
import {mkdir,readFile} from "node:fs/promises";

const base="http://127.0.0.1:3417";
const executablePath=process.env.CHROME_PATH || (process.platform==="win32"
  ?"C:/Program Files/Google/Chrome/Application/chrome.exe":"/usr/bin/google-chrome");
const browser=await chromium.launch({executablePath,headless:true});
const context=await browser.newContext({baseURL:base,viewport:{width:1280,height:900}});
const p=await context.newPage();
const failures=[];
p.on("pageerror",e=>failures.push(e.message.slice(0,100)));
p.on("console",msg=>{if(msg.type()==="error") console.log("Browser error:",msg.text().slice(0,120))});
await p.route("**/*",r=>new URL(r.request().url()).origin===base?r.continue():r.abort());
p.setDefaultTimeout(12000);
const button=name=>p.getByRole("button",{name});
const visible=async text=>p.getByText(text,{exact:false}).first().waitFor();
const visit=async path=>{await p.goto(path,{waitUntil:"networkidle"});};
const email="owner-"+Date.now()+"@fixture.invalid";
const password=crypto.randomUUID();
const hostname="site.fixture.org";
await mkdir("artifacts",{recursive:true});
try {
  await p.emulateMedia({colorScheme:"light"});
  await visit("/login?mode=register");
  const theme=p.getByRole("button",{name:/Switch to (dark|light) mode/});
  await theme.click();
  for(const kind of ["Create account","Sign in"]){
    await p.locator('input[name=email]').fill(email);
    await p.locator('input[name=password]').fill(password);
    await button(kind).click();
    if(kind==="Create account") await visible("Check your email");
  }
  await visible("Severity distribution");
  assert.equal(await p.locator("html").getAttribute("data-theme"),"dark");
  const panel=()=>p.locator(".surface .rounded-3xl").first().evaluate(el=>getComputedStyle(el).backgroundColor);
  const darkPanel=await panel();
  await theme.click();
  assert.notEqual(await panel(),darkPanel);
  const session=(await context.cookies()).find(c=>c.name==="zt");
  assert(session?.httpOnly && session.sameSite==="Lax");
  console.log("Registration, login, HTTP-only session and dashboard passed");
  await visit("/dashboard/targets");
  await p.getByLabel("Exact hostname").fill(hostname);
  await button("Register hostname").click();
  await button("Verify DNS").click();
  await p.getByRole("checkbox").check();
  await button("Grant authorization").click();
  await button("Revoke authorization").waitFor();
  await visit("/dashboard/monitoring");
  await p.locator("input[name=repeat]").check();
  await p.locator("input[name=consent]").check();
  await button("Check availability").click();
  await visible("123 ms");
  const monitorLink=await p.locator("a[download]").getAttribute("href");
  const reportResponse=await context.request.get(monitorLink);
  assert.equal((await reportResponse.json()).checks.at(-1).http_status,200);
  await p.screenshot({path:"artifacts/monitoring.png",fullPage:true});
  await button("Stop pending checks").click();
  await visible("Pending checks stopped.");
  console.log("Fixture monitoring, history, report and cancellation passed");
  await visit("/dashboard/assessments");
  await button("Run sample").click();
  await visible("100% coverage");
  console.log("DNS fixture, authorization and Celery worker passed");
  const report={format:"zerotrace-1",hostname,findings:[{id:"CFG-1",title:"HSTS missing",severity:"medium",evidence:"raw-discard"}]};
  const bom={bomFormat:"CycloneDX",specVersion:"1.6",version:1,components:[{name:"example",type:"library",version:"1.0.0",purl:"pkg:npm/example@1.0.0"}]};
  for(const data of [bom,report]){
    await visit("/dashboard");
    await p.getByText("Import a security report",{exact:false}).click();
    await p.locator('input[type=file]').setInputFiles({name:"test.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(data))});
    await button("Import JSON").click();
    await visible("Imported. Open History");
  }
  await visit("/dashboard");
  await p.locator("summary").getByText("HSTS missing",{exact:true}).waitFor();
  assert.equal(await p.locator("html").getAttribute("data-theme"),"light");
  await p.screenshot({path:"artifacts/overview-light.png",fullPage:true});
  await theme.click();
  await p.screenshot({path:"artifacts/overview.png",fullPage:true});
  for(const [route,action] of [["dependencies","Check OSV"],["insights","Generate guidance"]]){
    await visit("/dashboard/"+route);
    await p.getByRole("checkbox").check();
    await button(action).click();
    await visible("Review saved.");
  }
  await p.locator('select[name="slot"]').selectOption("1");
  await p.getByRole("checkbox").check();
  await button("Generate guidance").click();
  await visible("AI quota or spending limit reached");
  await visible("Review this sample policy");
  assert(!(await p.locator("body").innerText()).includes("hidden-private-value"));
  console.log("Both imports, mocked AI, quota warning, saved guidance and OSV passed");
  await visit("/dashboard");
  await p.getByText("Ask security copilot").click();
  const ask=button("What should I address first?");
  assert(await ask.isDisabled());
  await p.locator(".pulse-card input[type=checkbox]").check();
  await ask.click();
  await visible("Review this sample policy");
  const question=p.getByLabel("Ask about evidence");
  await question.fill("Show open findings");
  await question.press("Enter");
  await visible("Local record");
  await question.fill("What changed?");
  await question.press("Enter");
  await p.locator(".pulse-turn").nth(2).waitFor();
  await button("Clear conversation").click();
  assert.equal(await p.locator(".pulse-turn").count(),0);
  console.log("Copilot consent, cited answer and conversation clearing passed");
  await visit("/dashboard/reviews");
  await button("Review now").click();
  await visible("Review saved.");
  await visible("1 active finding");
  await visible("Saved OSV results");
  await button("Enable daily reviews").click();
  await visible("Daily reviews enabled.");
  for(let i=0;i<18 && !(await p.locator("summary").filter({hasText:"Scheduled"}).count());i++){
    await p.waitForTimeout(4000);
    await visit("/dashboard/reviews");
  }
  await p.locator("summary").filter({hasText:"Scheduled"}).first().waitFor();
  await p.screenshot({path:"artifacts/reviews.png",fullPage:true});
  await button("Stop daily reviews").click();
  await visible("Daily reviews stopped.");
  const links=p.locator("details[open]").first();
  const guidance=await links.getByText("AI guidance").getAttribute("href");
  const exportLink=await links.getByText("Create PDF or JSON").last().getAttribute("href");
  await visit(guidance);
  assert.equal(await p.getByLabel("Review record").inputValue(),new URL(guidance,base).searchParams.get("record"));
  await visit(exportLink);
  assert.equal(await p.getByLabel("Assessment to export").inputValue(),new URL(exportLink,base).searchParams.get("record"));
  console.log("Manual and scheduled offline evidence reviews passed");
  await visit("/dashboard/reports");
  await button("Create report").click();
  await visible("Findings by severity");
  await visible("Executive summary");
  await visible("Why it matters");
  await visible("How to verify the fix");
  await p.screenshot({path:"artifacts/structured-report.png",fullPage:true});
  const downloadLink=await p.locator("a[download]").first().getAttribute("href");
  for(const format of ["pdf","json"]){
    const [download]=await Promise.all([p.waitForEvent("download"),p.locator('a[download][href$="/'+format+'"]').click()]);
    const bytes=await readFile(await download.path());
    if(format==="pdf") assert.equal(bytes.subarray(0,5).toString(),"%PDF-");
    else {
      const doc=JSON.parse(bytes);
      assert.equal(doc.target,hostname);
      assert.equal(doc.severity_counts.medium,1);
      assert.equal(doc.findings.medium[0].fix_steps.length,2);
      assert(doc.findings.medium[0].verification);
      assert.equal(doc.ai_insights.length,1);
      assert(!bytes.toString().includes("raw-discard"));
    }
  }
  await p.setViewportSize({width:390,height:844});
  await p.screenshot({path:"artifacts/reports-mobile.png",fullPage:true});
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  await visit("/dashboard");
  await p.getByText("Import a security report",{exact:false}).click();
  const example=await (await context.request.get("/report.example.json")).json();
  await p.locator('input[type=file]').setInputFiles({name:"sample.json",mimeType:"application/json",
    buffer:Buffer.from(JSON.stringify({...example,hostname}))});
  await button("Import JSON").click();
  await visible("Imported. Open History");
  await visit("/dashboard");
  for(const [code,title] of [["CWE-89","SQL injection"],["CWE-79","Reflected XSS"]]){
    await p.getByLabel("Weakness category").selectOption(code);
    const finding=p.locator("summary").filter({hasText:title});
    await finding.click();
    await visible("CWE supplied by the importer");
    assert.equal(await p.locator("summary").filter({hasText:/CWE-(89|79)/}).count(),1);
    assert(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  }
  console.log("Mobile SQL injection and XSS import filters passed");
  await p.getByText("GitHub issue",{exact:true}).click();
  const repository=p.getByLabel("GitHub repository");
  await repository.fill("owner/..");
  assert(await button("Preview issue").isDisabled());
  await repository.fill("owner/example");
  await button("Preview issue").click();
  const approval=p.getByLabel(/I approve sharing this draft/);
  await approval.waitFor();
  const link=p.getByText("Open draft on GitHub");
  assert.equal(await link.count(),0);
  await approval.check();
  const url=new URL(await link.getAttribute("href"));
  assert.equal(url.origin+url.pathname,"https://github.com/owner/example/issues/new");
  assert(!url.searchParams.get("body").includes(hostname));
  await visit("/dashboard/security");
  await visible("OWASP Top 10");
  const cells=p.locator("button[aria-label*='UTC ·']");
  assert.equal(await cells.count(),91);
  await cells.last().click();
  await visible("Clear filter");
  await p.locator("summary").filter({hasText:"Injection"}).click();
  await visible("CWE-89");
  assert(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  console.log("GitHub consent, mobile heatmap and OWASP mapping passed");
  await visit("/dashboard/targets");
  await button("Revoke authorization").click();
  await button("Grant authorization").waitFor();
  assert.equal((await context.request.get(monitorLink)).status(),404);
  assert.equal((await context.request.get(downloadLink)).status(),404);
  await button("Sign out").click();
  await visible("Welcome back");
  assert.equal((await context.request.get(downloadLink)).status(),401);
  assert.deepEqual(failures,[]);
  console.log("Signed-in PDF and JSON, mobile layout, revocation and logout passed");
} catch(error) {
  console.error("Fixture route",new URL(p.url()).pathname,failures);
  await p.screenshot({path:"artifacts/failure.png",fullPage:true}).catch(()=>{});
  throw error;
} finally {
  await browser.close();
}
