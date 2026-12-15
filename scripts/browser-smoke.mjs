import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const { chromium } = await import(pathToFileURL(process.env.CERATINE_PLAYWRIGHT_MODULE).href);
let input = "";
for await (const chunk of process.stdin) input += chunk;
const settings = JSON.parse(input);
const output = process.env.CERATINE_AV_SCREENSHOTS;
await mkdir(output, { recursive: true });
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CERATINE_BROWSER_EXECUTABLE,
});
try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    colorScheme: "light",
  });
  await context.addCookies([
    {
      name: settings.cookie_name,
      value: settings.cookie,
      url: settings.url,
      httpOnly: true,
      sameSite: "Lax",
    },
  ]);
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  for (const theme of ["light", "dark"]) {
    await page.goto(settings.url);
    await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
      localStorage.setItem("ceratine-av-theme", theme);
    }, theme);
    for (const [name, path, heading] of [
      ["definitions", "/", "Definition catalogue"],
      ["artifact", `/artifacts/${settings.artifact}`, "Ceratine marker · reviewed fixture"],
      ["staff", "/staff", "Admin access"],
      ["releases", "/releases", "Release approvals"],
    ]) {
      const response = await page.goto(settings.url + path);
      assert.equal(response.status(), 200);
      assert.equal(await page.locator("h1").textContent(), heading);
      if(name==="artifact") assert.equal(await page.getByRole("button",{name:"Approve & publish"}).count(),1);
      if(name==="releases") assert.equal(await page.getByText("Signed",{exact:true}).count(),1);
      assert.equal(await page.locator(".help:visible").count(), 0, "Help must be collapsed");
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
        false,
        "No page overflow",
      );
      await page.screenshot({ path: `${output}/${name}-${theme}.png`, fullPage: true });
    }
  }
  await page.goto(settings.url);
  await page.getByLabel("About Stage an update").click();
  assert.equal(await page.locator(".help:visible").count(), 1);
  await page.keyboard.press("Escape");
  assert.equal(await page.locator(".help:visible").count(), 0);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(settings.url);
  assert.equal(
    await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
    false,
    "Mobile overflow",
  );
  await page.screenshot({ path: `${output}/definitions-mobile.png`, fullPage: true });
  await context.clearCookies();
  await page.goto(settings.url);
  assert.equal(new URL(page.url()).pathname, "/login");
  assert.equal(await page.getByRole("link", { name: /Continue with Auth Center/ }).count(), 1);
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme: theme});
    await page.goto(settings.url + "/login");
    assert.equal(await page.locator("h1").textContent(), "Admin sign-in");
    assert.equal(await page.locator("nav, aside, header, footer, .workspace").count(), 0);
    assert.doesNotMatch(await page.content(), /Definitions|Releases|Activity|ANTIVIRUS|Staff|staff|app\.css|app\.js/);
    assert.deepEqual(await page.locator("a").evaluateAll(xs => xs.map(x=>x.getAttribute("href"))), ["/auth/start"]);
    await page.screenshot({path: `${output}/admin-login-mobile-${theme}.png`,fullPage:true});
    await page.setViewportSize({width:1440,height:1000});
    await page.screenshot({path: `${output}/admin-login-${theme}.png`,fullPage:true});
    await page.setViewportSize({width:390,height:844});
  }
  assert.deepEqual(errors, []);
  console.log(
    "Browser smoke passed: four admin pages in light/dark, mobile, info controls, unauthenticated redirect; 13 screenshots.",
  );
} finally {
  await browser.close();
}
