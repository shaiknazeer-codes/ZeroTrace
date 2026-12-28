import {chromium} from "playwright-core";
import assert from "node:assert/strict";
import {mkdir} from "node:fs/promises";
await mkdir("artifacts",{recursive:true});
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH || (process.platform==="win32"
  ?"C:/Program Files/Google/Chrome/Application/chrome.exe":"/usr/bin/google-chrome")});
const base="http://127.0.0.1:3000";
try{
  for(const width of [1440,375,320]){
    const page=await browser.newPage({viewport:{width,height:970},reducedMotion:"reduce",colorScheme:width===375?"dark":"light"});
    const problems=[];
    page.on("pageerror",e=>problems.push(e.message));
    await page.route("**/*",r=>{
      const u=new URL(r.request().url());
      if(u.origin===base && r.request().method()==="GET" && !u.pathname.startsWith("/api/"))return r.continue();
      problems.push(u.pathname);return r.abort();
    });
    await page.goto(base+"/demo",{waitUntil:"networkidle"});
    assert.equal(await page.locator(".pulse-ring strong").innerText(),"89");
    await page.locator(".pulse-bars button").first().click();
    assert.equal(await page.locator(".pulse-ring strong").innerText(),"33");
    const chooser=page.locator("article select").first();
    await chooser.selectOption("resolved");
    assert.match(await page.locator("body").innerText(),/5 open or in progress/);
    assert.equal(await page.locator(".pulse-ring strong").innerText(),"33");
    await page.getByText("Reset demo").click();
    assert.equal(await page.locator(".pulse-ring strong").innerText(),"89");
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.screenshot({path:"artifacts/demo-"+width+".png",fullPage:true});
    if(width===1440)await page.pdf({path:"artifacts/demo-preview.pdf",format:"A4",printBackground:true});
    assert.deepEqual(problems,[]);
    await page.close();
    console.log("Isolated demo passed",width);
  }
}finally{await browser.close()}
