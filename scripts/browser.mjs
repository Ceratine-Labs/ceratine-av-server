// Signs in as a person does and presses every button on the Admin site, then
// photographs every page. Started by central/browser_test.go, which passes the
// addresses on stdin and keeps the mock Auth Center running.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const { chromium } = await import(pathToFileURL(process.env.CERATINE_PLAYWRIGHT_MODULE).href);
let input = "";
for await (const chunk of process.stdin) input += chunk;
const { url, issuer, helper, real } = JSON.parse(input);
const shots = process.env.CERATINE_AV_SCREENSHOTS;
await mkdir(shots, { recursive: true });

const browser = await chromium.launch({ headless: true, executablePath: process.env.CERATINE_BROWSER_EXECUTABLE || undefined });
const trouble = [];
let pressed = 0;
try {
  const context = await browser.newContext({ viewport: { width: 1900, height: 1000 }, colorScheme: "light", permissions: ["clipboard-read", "clipboard-write"] });
  const page = await context.newPage();
  page.on("pageerror", (e) => trouble.push(`script: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error" && !m.location().url.startsWith(issuer)) trouble.push(`console: ${m.text()} ${m.location().url}`); });
  page.on("response", (r) => { if (r.status() >= 400 && new URL(r.url()).origin === url) trouble.push(`${r.status()} ${r.request().method()} ${r.url()}`); });

  const settle = () => page.waitForLoadState("networkidle");
  const press = async (name, at = page) => { pressed++; await at.getByRole("button", { name, exact: true }).first().click(); };
  const dialog = () => page.locator("dialog[open]");
  const said = async (text) => { await page.getByRole("status").filter({ hasText: text }).waitFor({ timeout: 60000 }); };
  const confirm = async (name) => { await press(name, dialog()); await settle(); };
  const atAuthCenter = async () => { await page.waitForURL(`${issuer}/authorize*`); await page.click("#go"); await settle(); };

  // Sign in.
  await page.goto(url);
  assert.equal(new URL(page.url()).pathname, "/login");
  assert.doesNotMatch(await page.content(), /[Tt]hreat|Sources|Servers|Staff|staff/);
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const width of [1900, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
      await page.screenshot({ path: `${shots}/login-${width}-${scheme}.png` });
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1900, height: 1000 });
  await page.getByRole("link", { name: "Continue with Auth Center" }).click();
  await atAuthCenter();
  assert.equal(await page.locator("h1").first().textContent(), "Home");
  await page.screenshot({ path: `${shots}/home-first-import-1900-light.png`, fullPage: true });

  // Every source waits; accept each one.
  await page.goto(`${url}/sources`);
  const names = await page.locator("[data-source]").evaluateAll((list) => list.map((x) => [x.dataset.source, x.dataset.state]));
  assert.equal(names.length, 10);
  await page.screenshot({ path: `${shots}/sources-waiting-1900-light.png`, fullPage: true });
  let accepted = 0;
  for (const [id, state] of names) {
    if (state !== "waiting" || accepted === 2) continue;
    await page.goto(`${url}/sources/${id}`);
    if (!accepted) await page.screenshot({ path: `${shots}/source-waiting-1900-light.png`, fullPage: true });
    await press("Use it");
    if (!accepted) await page.screenshot({ path: `${shots}/dialog-use-it-1900-light.png` });
    await confirm("Use it");
    await said("Live, and on the threat list.");
    accepted++;
  }
  if (real) {
    await page.goto(`${url}/sources`);
    await press("Use all 8");
    await page.screenshot({ path: `${shots}/dialog-use-all-1900-light.png` });
    await confirm("Use them all");
    await said("Live, and on the threat list.");
    assert.equal(await page.locator('[data-source][data-state="fresh"]').count(), 10);
  }

  // Leave a refresh out, undo one, switch off and on, refresh now.
  assert.equal(await (await fetch(`${helper}/second`)).text(), "waiting");
  await page.goto(`${url}/sources/threatlabz`);
  await press("Leave it out");
  await said("Left out.");
  assert.equal(await (await fetch(`${helper}/second`)).text(), "waiting");
  await page.reload();
  await press("Use it");
  await confirm("Use it");
  await said("Live, and on the threat list.");
  await page.screenshot({ path: `${shots}/source-changed-1900-light.png`, fullPage: true });
  await press("Undo");
  await confirm("Undo");
  await said("Back to the one before.");
  await press("Switch off");
  await confirm("Switch off");
  await said("Switched off.");
  await press("Switch on");
  await confirm("Switch on");
  await said("Switched on.");
  await press("Refresh now");
  await settle();
  // The page follows the refresh by itself until it is over.
  await page.waitForFunction(() => document.querySelector("h1[data-state]")?.dataset.state !== "refreshing", null, { timeout: 60000 });

  // Add our own, after the second factor ran out: the form comes back filled in.
  const mine = "ab".repeat(32);
  await fetch(`${helper}/age`);
  await page.goto(`${url}/threats`);
  await press("Add our own");
  await page.screenshot({ path: `${shots}/dialog-add-1900-light.png` });
  await dialog().getByLabel("Name", { exact: true }).fill("Invoice dropper");
  await dialog().getByLabel("Level").selectOption("high");
  await dialog().locator("textarea").fill(mine);
  await dialog().getByLabel("Why, in one line").fill("Found at Example Foods");
  await press("Add", dialog());
  await atAuthCenter();
  assert.equal(new URL(page.url()).pathname, "/threats");
  assert.equal(await dialog().getByLabel("Name", { exact: true }).inputValue(), "Invoice dropper");
  assert.equal(await dialog().getByLabel("Level").inputValue(), "high");
  assert.equal(await dialog().locator("textarea").inputValue(), mine);
  await page.screenshot({ path: `${shots}/dialog-back-from-second-factor-1900-light.png` });
  await confirm("Add");
  await said("Added, and on the threat list.");
  assert.equal(await page.locator("h1").first().textContent(), "Invoice dropper");

  // Wrong: the reason, and the form.
  for (const [kind, value] of [["Driver", "half"], ["Certificate", "0c15"]]) {
    await page.goto(`${url}/threats`);
    await press("Add our own");
    await dialog().getByLabel(kind, { exact: true }).check();
    await dialog().getByLabel("Name", { exact: true }).fill("Wrong one");
    await dialog().locator("textarea").fill(value);
    await dialog().getByLabel("Why, in one line").fill("Just to see");
    await confirm("Add");
    assert.match(await dialog().getByRole("alert").textContent(), /hexadecimal|issuer/);
    assert.equal(await dialog().getByLabel(kind, { exact: true }).isChecked(), true);
    await page.screenshot({ path: `${shots}/dialog-${kind.toLowerCase()}-refused-1900-light.png` });
    await press("Close", dialog());
  }
  for (const [kind, name, value] of [["Remote tool", "Example Remote", "Example Remote\nexremote.exe\n*.example.com"], ["Driver", "oldmouse.sys", "cd".repeat(32)]]) {
    await page.goto(`${url}/threats`);
    await press("Add our own");
    await dialog().getByLabel(kind, { exact: true }).check();
    await dialog().getByLabel("Name", { exact: true }).fill(name);
    await dialog().getByLabel("Level").selectOption("low");
    await dialog().locator("textarea").fill(value);
    await dialog().getByLabel("Why, in one line").fill("Nobody approved it");
    await confirm("Add");
    await said("Added, and on the threat list.");
  }

  // Allow a file from its threat, stop that, withdraw a threat, put it back.
  await page.goto(`${url}/threats/own:invoice-dropper`);
  await press("Allow for everybody");
  await dialog().getByLabel("Why").fill("It was the customer's own installer");
  await page.screenshot({ path: `${shots}/dialog-allow-1900-light.png` });
  await confirm("Allow");
  await said("Allowed for everybody.");
  await page.goto(`${url}/threats`);
  await press("Stop allowing");
  await confirm("Stop allowing");
  await said("No longer allowed.");
  await page.goto(`${url}/threats`);
  await press("Allow a file");
  await dialog().getByLabel("Fingerprints").fill("ef".repeat(32));
  await dialog().getByLabel("Name", { exact: true }).fill("Till update");
  await dialog().getByLabel("Why").fill("Signed by the till's maker");
  await confirm("Allow");
  await said("Allowed for everybody.");
  await page.goto(`${url}/threats/own:oldmouse-sys`);
  await press("Withdraw");
  await dialog().getByLabel("Why").fill("It was a mouse driver");
  await confirm("Withdraw");
  await said("Withdrawn. It is off the threat list.");
  await page.screenshot({ path: `${shots}/threat-withdrawn-1900-light.png`, fullPage: true });
  await press("Put back");
  await confirm("Put back");
  await said("Back on the threat list.");

  // Pause and publish again.
  await page.goto(url);
  await press("Pause publishing");
  await confirm("Pause");
  await said("Paused.");
  await press("Publish again");
  await confirm("Publish again");
  await said("Publishing again.");

  // Servers: the key is shown once, copied, works, is made new, and is then withdrawn.
  let key = "";
  for (const name of ["mesh.example.com", "mesh.example.net", "old.example.com"]) {
    await page.goto(`${url}/servers`);
    await press("Add a server");
    await dialog().getByLabel("Name").fill(name);
    await confirm("Make the key");
    key = await page.locator("#new-key").textContent();
    assert.match(key, /^avf_[\w-]{43}$/);
    await page.locator(".key").getByRole("button", { name: "Copy" }).click();
    pressed++;
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), key);
    if (name === "mesh.example.com") {
      await page.screenshot({ path: `${shots}/server-key-1900-light.png`, fullPage: true });
      for (let i = 0; i < 3; i++) assert.equal((await fetch(`${url}/api/v1/threat-list`, { headers: { Authorization: `Bearer ${key}` } })).status, 200);
      const asked = await fetch(`${url}/api/v1/lookup`, { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: JSON.stringify({ sha256: [mine, "00".repeat(32)] }) });
      assert.equal((await asked.json()).sha256[mine].verdict, "threat");
    }
  }
  assert.equal((await page.goto(`${url}/customers`)).url(), `${url}/servers`, "its old address still opens it");
  assert.equal(await page.content().then((c) => c.includes(key)), false, "the key is shown once");
  const status = async (k) => (await fetch(`${url}/api/v1/threat-list`, { headers: { Authorization: `Bearer ${k}` } })).status;
  const old = page.getByRole("row").filter({ hasText: "old.example.com" });
  await old.getByRole("button", { name: "New key" }).click();
  assert.match(await dialog().textContent(), /old\.example\.com/);
  await page.screenshot({ path: `${shots}/dialog-new-key-1900-light.png` });
  await confirm("Make the key");
  const fresh = await page.locator("#new-key").textContent();
  assert.notEqual(fresh, key);
  assert.deepEqual([await status(key), await status(fresh)], [401, 200], "the old key ends, the new one works");
  key = fresh;
  await page.goto(`${url}/servers`);
  assert.equal(await page.getByRole("row").filter({ hasText: "old.example.com" }).count(), 1);
  await old.getByRole("button", { name: "Withdraw" }).click();
  assert.match(await dialog().textContent(), /old\.example\.com/);
  await confirm("Withdraw");
  await said("The key no longer works.");
  assert.equal(await status(key), 401);

  // Check a fingerprint.
  await page.goto(`${url}/check`);
  const some = real ? "\n1b6511898e2d000000000000000000000000000000000000000000000000000f\na9affdcdb398d437e2e1cd9bc1ccf2d101d79fc6d87e95e960e50847a141faa4" : "";
  await page.getByLabel("Fingerprints").fill(`${mine}\n${"ef".repeat(32)}\n${"00".repeat(32)}${some}`);
  await press("Check");
  await settle();
  const answers = await page.locator("td[data-label=Answer]").allTextContents();
  assert.deepEqual(answers.slice(0, 3), ["Threat", "Allowed", "Unknown"]);
  if (real) assert.equal(answers[4], "Known good");
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const width of [1900, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
      await page.screenshot({ path: `${shots}/check-${width}-${scheme}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1900, height: 1000 });
  await page.emulateMedia({ colorScheme: "light" });

  // Admins: add by address, change, and nobody can shut everybody out.
  await page.goto(`${url}/admins`);
  await press("Add an admin");
  await dialog().getByLabel("Email").fill("sam@example.com");
  await dialog().getByLabel("Name").fill("Sam Example");
  await page.screenshot({ path: `${shots}/dialog-admin-1900-light.png` });
  await confirm("Add");
  await said("Saved.");
  await page.getByRole("row").filter({ hasText: "Sam Example" }).getByRole("button", { name: "Change" }).click();
  assert.equal(await dialog().getByLabel("Threats only").isChecked(), true);
  await dialog().getByLabel("Full access").check();
  await confirm("Save");
  await said("Saved.");
  assert.match(await page.getByRole("row").filter({ hasText: "Sam Example" }).textContent(), /Full access/);

  // Search and filters.
  for (const [q, at] of real ? [["anydesk", "AnyDesk"], ["rtcore64.sys", "RTCore64"], ["hostname that nobody has", null], [mine, "Invoice dropper"]] : [["emotet", "Emotet"], [mine, "Invoice dropper"]]) {
    await page.goto(`${url}/threats`);
    await page.getByRole("searchbox").fill(q);
    await page.getByRole("searchbox").press("Enter");
    await settle();
    if (at) assert.match((await page.locator("tbody").first().textContent()).toLowerCase(), new RegExp(at.toLowerCase()));
    else assert.equal(await page.locator(".empty").textContent(), "Nothing like that.");
  }
  await page.goto(`${url}/threats`);
  await page.getByLabel("Kind").selectOption("driver");
  await page.waitForURL(/kind=driver/);
  await settle();
  await page.locator("tr[data-href]").first().locator("td").nth(3).click();
  await page.waitForURL(/\/threats\/.+/);

  // Help: on a press, gone with Escape.
  await page.goto(`${url}/threats`);
  await page.getByRole("button", { name: "About threats" }).click();
  assert.equal(await page.locator(".tip-text:visible").count(), 1);
  await page.screenshot({ path: `${shots}/help-1900-light.png` });
  await page.keyboard.press("Escape");
  assert.equal(await page.locator(".tip-text:visible").count(), 0);

  // Every page, wide and phone, light and dark.
  const threat = real ? "/threats/loldrivers:rtcore64" : "/threats/threatlabz:emotet";
  const pages = [["home", "/"], ["threats", "/threats"], ["threats-found", "/threats?q=emotet"], ["threat", threat], ["threat-own-tool", "/threats/own:example-remote"], ["sources", "/sources"], ["source", "/sources/threatlabz"], ["servers", "/servers"], ["admins", "/admins"], ["activity", "/activity"]];
  if (real) pages.push(["threat-tool", "/threats/lolrmm:anydesk"], ["threat-malware", "/threats/eset:agrius"], ["threat-certificate", "/threats/reversinglabs:77019a082385e4b73f569569c9f87bb8"], ["threat-report", "/threats/volexity:sonicwall"], ["threats-page-2", "/threats?page=2"], ["threats-volexity", "/threats?source=volexity"], ["source-talos", "/sources/talos"], ["threats-left-out", "/threats?state=left"], ["threats-twice", "/threats?state=twice"]);
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const width of [1900, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
      for (const [name, path] of pages) {
        const answer = await page.goto(url + path);
        assert.equal(answer.status(), 200, path);
        await settle();
        assert.equal(await page.locator(".tip-text:visible").count(), 0, "help is closed");
        const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
        if (wide > 0) trouble.push(`${name} at ${width}: ${wide}px too wide`);
        const cut = await page.evaluate(() => [...document.querySelectorAll(".card")].filter((x) => x.scrollWidth > x.clientWidth + 1).length);
        if (cut) trouble.push(`${name} at ${width}: something is cut off`);
        if (/[Ss]taff/.test(await page.evaluate(() => document.body.innerText))) trouble.push(`${name}: says staff`);
        await page.screenshot({ path: `${shots}/${name}-${width}-${scheme}.png`, fullPage: true });
      }
    }
  }
  await page.setViewportSize({ width: 1900, height: 1000 });
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto(url);
  await page.getByRole("button", { name: "Light or dark" }).click();
  pressed++;
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");

  // Sign out: the button that answered "Origin refused" on the first site.
  await press("Sign out");
  await page.waitForURL(/\/login/);
  await page.goto(url);
  assert.equal(new URL(page.url()).pathname, "/login");
  assert.deepEqual(trouble, []);
  console.log(`Signed in, pressed ${pressed} buttons, signed out. Every form was sent by the browser itself.`);
} catch (e) {
  for (const p of browser.contexts()[0]?.pages() ?? []) {
    await p.screenshot({ path: `${shots}/failed.png`, fullPage: true }).catch(() => {});
    console.log("At", p.url());
  }
  console.log(trouble.join("\n"));
  throw e;
} finally {
  await browser.close();
}
