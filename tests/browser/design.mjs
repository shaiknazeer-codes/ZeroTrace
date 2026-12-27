import {chromium} from "playwright-core";
import assert from "node:assert/strict";
import {mkdir} from "node:fs/promises";

const browser=await chromium.launch({executablePath:process.env.CHROME_PATH || (process.platform==="win32"
  ?"C:/Program Files/Google/Chrome/Application/chrome.exe":"/usr/bin/google-chrome")});
const base="http://127.0.0.1:3000";
try {
  await mkdir("artifacts",{recursive:true});
  for(const [width,height] of [[1440,900],[390,844],[768,960],[320,700]]){
    const page=await browser.newPage({viewport:{width,height},reducedMotion:width<400?"reduce":"no-preference"});
    const errors=[];
    page.on("pageerror",e=>errors.push(e.message));
    await page.route("**/*",r=>new URL(r.request().url()).origin===base?r.continue():r.abort());
    for(const path of ["/","/login","/login?mode=register"]){
      await page.goto(base+path,{waitUntil:"networkidle"});
      await page.evaluate(()=>document.fonts.ready);
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
      const theme=page.getByRole("button",{name:/Switch to (dark|light) mode/});
      if(path==="/"){
        assert.equal(await page.locator("html").getAttribute("data-theme"),"system");
        await page.emulateMedia({colorScheme:"dark"});
        const background=()=>page.locator("main").evaluate(el=>getComputedStyle(el).backgroundColor);
        const dark=await background();
        await theme.click();
        assert.notEqual(await background(),dark);
        await theme.press("Enter");
        await page.emulateMedia({colorScheme:"light"});
        assert.equal(await background(),dark);
        await page.reload({waitUntil:"networkidle"});
        assert.equal(await page.locator("html").getAttribute("data-theme"),"dark");
        assert.equal(await background(),dark);
        await page.waitForTimeout(1500);
        await page.screenshot({path:"artifacts/dark-"+width+".png"});
        await theme.click();
        await page.waitForFunction(()=>document.querySelector("canvas")?.getContext("2d").getImageData(0,0,1400,1400).data.some(x=>x>0));
        await page.waitForTimeout(1500);
        await page.screenshot({path:"artifacts/home-"+width+".png"});
        await page.locator(".actions a").last().focus();
        await page.keyboard.press("Enter");
        await page.waitForURL("**/#workflow");
        await page.locator("summary").first().focus();
        await page.keyboard.press("Enter");
        assert.equal(await page.locator("details[open]").count(),1);
      } else {
        assert.equal(await page.locator("html").getAttribute("data-theme"),path==="/login"?"light":"dark");
        if(path==="/login") await theme.press("Space");
        await page.locator("input[type=email]").waitFor();
        if(path==="/login")await page.screenshot({path:"artifacts/login-"+width+".png"});
      }
    }
    assert.deepEqual(errors,[]);
    console.log(width,"passed");
    await page.close();
  }
}finally{await browser.close()}
