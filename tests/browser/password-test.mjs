import {chromium} from "playwright-core";
import assert from "node:assert/strict";
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||"C:/Program Files/Google/Chrome/Application/chrome.exe"});
try {
  for(const register of [true,false]){
    const page=await browser.newPage({viewport:{width:375,height:812}});
    await page.goto("http://localhost:3000/login"+(register?"?mode=register":""),{waitUntil:"networkidle"});
    const field=page.locator("#password");
    await field.fill("short");
    assert.equal(await field.evaluate(e=>e.checkValidity()),!register);
    await page.getByRole("button",{name:"Show password"}).click();
    assert.equal(await field.getAttribute("type"),"text");
    await page.getByRole("button",{name:"Hide password"}).click();
    assert.equal(await field.getAttribute("type"),"password");
    assert.equal(await field.inputValue(),"short");
    await field.fill("several unrelated demo words");
    assert(await field.evaluate(e=>e.checkValidity()));
    await page.close();
  }
  console.log("Sign-in and signup password checks passed");
}finally{await browser.close()}
