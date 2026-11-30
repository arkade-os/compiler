import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname } from "node:path";
import { once } from "node:events";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { strFromU8, unzipSync } from "fflate";
import { chromium } from "playwright";

const root = new URL("../../../playground/", import.meta.url);
const prefix = "/compiler/pr-previews/pr-5/";
const media = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".svg": "image/svg+xml", ".woff2": "font/woff2",
};

test("Playground Studio opens source projects, edits graphs, compiles, and simulates", { timeout: 90_000 }, async (t) => {
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    const file = new URL(pathname.slice(prefix.length) || "index.html", root);
    if (!pathname.startsWith(prefix) || !file.href.startsWith(root.href)) {
      res.writeHead(404).end();
      return;
    }
    try {
      const data = await readFile(file);
      res.writeHead(200, { "Content-Type": media[extname(file.pathname)] ?? "application/octet-stream" }).end(data);
    } catch {
      res.writeHead(404).end();
    }
  }).listen(0, "127.0.0.1");
  t.after(() => { server.close(); });
  await once(server, "listening");
  const browser = await chromium.launch({ executablePath: process.env.STUDIO_CHROMIUM_PATH });
  t.after(() => browser.close());
  const url = `http://127.0.0.1:${server.address().port}${prefix}?compiler=master`;
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  const unexpected = [];
  page.on("pageerror", (error) => unexpected.push(error.message));
  await page.addInitScript(() => {
    let previous;
    window.dragTracking = { active: false, unrelatedUpdates: 0 };
    window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
      supportsFiber: true,
      inject: () => 1,
      onCommitFiberRoot(_, root) {
        function visit(fiber) {
          if (!fiber) return;
          const props = fiber.memoizedProps;
          if (props?.type === "card" && props.data?.title === "OrderBook") {
            window.dragTracking.observed = true;
            if (window.dragTracking.active && props.data !== previous) window.dragTracking.unrelatedUpdates++;
            previous = props.data;
          }
          visit(fiber.child);
          visit(fiber.sibling);
        }
        visit(root.current);
      },
    };
  });
  await page.goto(url);
  await page.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  const userEdit = "// source edit stays open across tabs";
  await page.evaluate((line) => {
    const editor = window.monaco.editor.getEditors()[0];
    editor.setValue(editor.getValue().replace("contract SingleSig", "contract EditedSingleSig") + `\n${line}\n`);
  }, userEdit);

  const sourceTab = page.getByRole("tab", { name: "Source editor" });
  const studioTab = page.getByRole("tab", { name: "Studio" });
  const studio = page.locator("#studio-host");
  const compileReady = studio.locator(".compiler-status.ready");
  const code = studio.locator(".code-content");
  const button = (name) => studio.getByRole("button", { name, exact: true });
  const node = (name) => studio.getByLabel(`Graph ${name}`, { exact: true });
  const sourceProject = studio.getByRole("region", { name: "Source project" });
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await sourceProject.getByRole("heading", { name: "EditedSingleSig", exact: true }).waitFor();
  await sourceProject.getByText(/Operator-enforced Arkade spend/).first().waitFor();
  assert.match(await sourceProject.getByLabel("Entry file").inputValue(), /single_sig\.ark$/);
  await button("Graph designer").click();
  await compileReady.waitFor();
  assert.equal(await sourceTab.getAttribute("aria-selected"), "false");
  assert.equal(await studio.locator("iframe").count(), 0);
  assert.equal(await page.evaluate(() => location.pathname), prefix);
  assert.ok(await page.locator('header img[alt="Arkade"]').evaluate((img) => img.complete && img.naturalWidth > 0));
  if (process.env.PLAYGROUND_SCREENSHOT_PATH) await page.screenshot({ path: process.env.PLAYGROUND_SCREENSHOT_PATH });

  assert.match(await code.textContent(), /contract Escrow/);
  const lines = studio.locator(".code-line");
  assert.ok((await lines.nth(2).boundingBox()).y > (await lines.first().boundingBox()).y);
  const download = page.waitForEvent("download");
  await button("Export project").click();
  const exported = await download;
  assert.equal(exported.suggestedFilename(), "arkade-studio-project.zip");
  const files = unzipSync(new Uint8Array(await readFile(await exported.path())));
  const json = (name) => JSON.parse(strFromU8(files[name]));
  assert.equal(json("artifacts/Escrow.json").contracts.FilledEscrow, json("artifacts/FilledEscrow.json").codeHash);
  assert.match(strFromU8(files["source/OrderBook.ark"]), /Graph transition: atomic-fill/);
  const graph = json("graph.json");

  const escrow = node("actor Escrow");
  const exit = node("exit Escrow refund");
  await escrow.click();
  const position = await escrow.boundingBox();
  const exitBefore = await exit.boundingBox();
  assert.ok(position && exitBefore);
  const [x, y] = [position.x + 70, position.y + 25];
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + 12, y + 6, { steps: 3 });
  await page.evaluate(() => { window.dragTracking.active = true; });
  await page.mouse.move(x + 36, y + 10, { steps: 12 });
  await page.evaluate(() => new Promise(requestAnimationFrame));
  const moved = (await escrow.boundingBox()).x;
  assert.ok(moved > position.x + 30, `Escrow moved from ${position.x} to ${moved}`);
  assert.ok(Math.abs(moved - position.x - ((await exit.boundingBox()).x - exitBefore.x)) < 1);
  assert.deepEqual(await page.evaluate(() => window.dragTracking), { active: true, unrelatedUpdates: 0, observed: true });
  await page.evaluate(() => { window.dragTracking.active = false; });
  await page.mouse.up();

  await button("Artifact JSON").click();
  assert.match(await code.textContent(), /"optimize": true/);
  await page.locator("#optimize-toggle").uncheck();
  await page.waitForFunction(() => document.getElementById("studio-host").shadowRoot
    .querySelector(".code-content")?.textContent.includes('"optimize": false'));
  await compileReady.waitFor();
  await sourceTab.click();
  assert.match(await page.evaluate(() => window.monaco.editor.getEditors()[0].getValue()), /source edit stays open/);
  await studioTab.click();
  await compileReady.waitFor();
  assert.ok(Math.abs((await escrow.boundingBox()).x - moved) < 1);
  assert.equal(await button("Artifact JSON").getAttribute("aria-pressed"), "true");
  await node("transition fill").click();
  const functionName = studio.getByLabel("Function name", { exact: true });
  await functionName.fill("recovered_fill");
  await compileReady.waitFor();
  await node("actor OrderBook").click();
  await page.waitForFunction(() => document.getElementById("studio-host").shadowRoot
    .querySelector(".code-content")?.textContent.includes('"contractName": "OrderBook"'));
  const expectedCodeHash = /"codeHash": "(sha256:[0-9a-f]+)"/.exec(await code.textContent())?.[1];
  assert.ok(expectedCodeHash);
  await button("Open in source editor").click();
  assert.match(await page.locator("#current-file").textContent(), /(?:^|\/)OrderBook\.ark$/);
  assert.equal(await sourceTab.getAttribute("aria-selected"), "true");
  const output = await page.waitForFunction(() => {
    const editor = window.monaco.editor.getEditors().find((item) => item.getContainerDomNode().id === "json-output");
    return editor?.getValue().includes('"contractName": "OrderBook"') && JSON.parse(editor.getValue());
  });
  assert.equal((await output.jsonValue()).codeHash, expectedCodeHash);

  await studioTab.click();
  await node("transition recovered_fill").click();
  await functionName.fill("other_fill");
  await compileReady.waitFor();
  await sourceTab.click();
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await node("transition recovered_fill").waitFor();
  await node("transition recovered_fill").click();
  assert.equal(await functionName.inputValue(), "recovered_fill");
  await functionName.fill("fill");
  await node("transition fill").waitFor();
  await compileReady.waitFor();
  assert.equal(await sourceProject.isVisible(), false);
  await node("actor FilledEscrow").click();
  assert.ok(await button("Simulate path").isDisabled());
  await node("transition fill").click();
  const amount = studio.getByLabel("Output 0 satoshis", { exact: true });
  await amount.fill("4001");
  await studio.locator(".compiler-status.invalid").waitFor();
  assert.ok(await button("Export project").isDisabled());
  assert.equal(await code.count(), 0);
  assert.equal(await studio.locator(".flow-card--transition.has-issue").count(), 1);
  await studio.getByRole("button", { name: /Diagnostics/ }).click();
  await studio.locator(".diagnostic-list").getByText(/Satoshis must balance/).waitFor();
  await amount.fill("4000");
  await compileReady.waitFor();

  await button("Simulate path").click();
  assert.equal(await studio.locator(".flow-card.is-active").count(), 5);
  const run = button("Run simulation");
  const outcome = studio.locator(".simulation-outcome");
  await run.click();
  await outcome.getByText("Simulation passed").waitFor();
  await studio.getByLabel("Input 0 preimage", { exact: true }).fill("feed");
  await run.click();
  await outcome.getByText("Simulation failed").waitFor();
  await studio.locator(".simulation-check.is-failed").getByText(/hashlock/).waitFor();
  await button("Close simulation").click();
  await node("exit Order refund").click();
  await studio.locator(".run-button").click();
  await run.click();
  await outcome.getByText("Simulation passed").waitFor();
  await studio.getByLabel("Seconds since mock confirmation", { exact: true }).fill("1");
  await run.click();
  await outcome.getByText("Simulation failed").waitFor();
  await button("Close simulation").click();

  await button("Contract actor").dragTo(studio.locator(".react-flow__pane"), { targetPosition: { x: 25, y: 25 } });
  await node("actor Actor1").waitFor();
  await compileReady.waitFor();
  const source = await node("actor Actor1").locator(".react-flow__handle.source:not(.flow-port--exit)").boundingBox();
  const target = await studio.locator(".flow-card--transition .react-flow__handle.target").boundingBox();
  assert.ok(source && target);
  await page.mouse.move(source.x + source.width / 2, source.y + source.height / 2);
  await page.mouse.down();
  await page.mouse.move(target.x + target.width / 2, target.y + target.height / 2, { steps: 12 });
  await page.mouse.up();
  await studio.locator(".flow-card--transition").getByText("3 in / 2 out", { exact: true }).waitFor();
  await studio.locator(".compiler-status.invalid").waitFor();
  assert.ok(await node("actor Actor1").locator(".flow-card.has-issue").count());
  const graphInput = studio.locator('input[accept*=".json"]');
  await page.evaluate(() => {
    const text = File.prototype.text;
    File.prototype.text = function () {
      if (this.name !== "slow.json") return text.call(this);
      return new Promise((resolve) => { window.finishOldImport = () => text.call(this).then(resolve); });
    };
  });
  graph.transitions[0].name = "outdated";
  await graphInput.setInputFiles({ name: "slow.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(graph)) });
  await page.waitForFunction(() => window.finishOldImport);
  await graphInput.setInputFiles({
    name: "graph.json", mimeType: "application/json", buffer: Buffer.from(files["graph.json"]),
  });
  await compileReady.waitFor();
  await page.evaluate(async () => {
    await window.finishOldImport();
    await new Promise(requestAnimationFrame);
  });
  await node("transition fill").waitFor();
  assert.equal(await node("actor Actor1").count(), 0);

  await button("Open .ark project").click();
  await sourceProject.getByLabel("Arkade files").setInputFiles(fileURLToPath(new URL("../examples/single_sig/single_sig.ark", root)));
  await sourceProject.getByRole("heading", { name: "SingleSig", exact: true }).waitFor();
  await sourceProject.getByLabel("Arkade project folder").setInputFiles(fileURLToPath(new URL("../examples/option/", root)));
  await sourceProject.getByLabel("Entry file").selectOption("option/option_vault.ark");
  await sourceProject.getByRole("heading", { name: "OptionVault", exact: true }).waitFor();
  await button("Graph designer").click();
  await node("transition fill").waitFor();
  assert.deepEqual(unexpected, []);

  const mobile = await browser.newPage({ viewport: { width: 390, height: 848 } });
  await mobile.addInitScript(() => localStorage.setItem("arkade-studio-v1", "{invalid"));
  await mobile.goto(`${url}&view=studio`);
  await mobile.locator("#studio-host .unsaved-status").waitFor();
  assert.equal(await mobile.evaluate(() => localStorage.getItem("arkade-studio-v1")), "{invalid");
  mobile.once("dialog", (dialog) => dialog.accept());
  await mobile.getByRole("button", { name: "Reset sample", exact: true }).click();
  await mobile.locator("#studio-host .unsaved-status").waitFor({ state: "hidden" });
  assert.equal(await mobile.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v1")).version), 1);
  assert.equal(await mobile.locator(".playground-header").evaluate((header) => header.scrollWidth), 390);
  assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth), 390);
});
