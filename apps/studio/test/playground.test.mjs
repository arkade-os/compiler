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
  const url = `http://127.0.0.1:${server.address().port}${prefix}`;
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
    editor.executeEdits("test", [{
      range: editor.getModel().getFullModelRange(),
      text: editor.getValue().replace("contract SingleSig", "contract EditedSingleSig") + `\n${line}\n`,
    }]);
    editor.pushUndoStop();
  }, userEdit);

  const sourceTab = page.getByRole("tab", { name: "Source editor" });
  const studioTab = page.getByRole("tab", { name: "Studio" });
  const studio = page.locator("#studio-host");
  const compileReady = studio.locator(".compiler-status.ready");
  const code = studio.locator(".code-content");
  const button = (name) => studio.getByRole("button", { name, exact: true });
  const projectMenu = studio.locator(".project-menu summary");
  async function clickProject(name) {
    await projectMenu.click();
    await button(name).click();
  }
  const paletteExit = studio.getByRole("complementary", { name: "Graph primitives and outline" })
    .getByRole("button", { name: "Edit Bitcoin exit", exact: true });
  const node = (name) => studio.getByLabel(`Graph ${name}`, { exact: true });
  const actions = studio.getByRole("group", { name: "Selected item actions" });
  const itemAction = (name) => actions.getByRole("button", { name, exact: true });
  const sourceProject = studio.getByRole("region", { name: "Source project" });
  const guide = studio.getByRole("region", { name: "Contract chain walkthrough" });
  const step = (name) => guide.getByRole("button", { name, exact: true });
  const dialogs = [];
  const recordDialog = async (dialog) => { dialogs.push(dialog.message()); await dialog.dismiss(); };
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await sourceProject.getByRole("heading", { name: "EditedSingleSig", exact: true }).waitFor();
  assert.match(await sourceProject.getByLabel("Entry file").inputValue(), /single_sig\.ark$/);
  const sourceInspector = sourceProject.getByLabel("Source inspector");
  await sourceProject.getByLabel("Spend path spend", { exact: true }).click();
  await sourceInspector.getByRole("heading", { name: "Arkade Script", exact: true }).waitFor();
  await sourceInspector.getByText(/<user> OP_CHECKSIG/).waitFor();
  await sourceProject.getByLabel("Spend path unilateral", { exact: true }).press("Enter");
  await sourceInspector.getByText(/OP_CHECKSEQUENCEVERIFY/).waitFor();
  assert.equal(await sourceInspector.getByRole("heading", { name: "Arkade Script", exact: true }).count(), 0);
  await button("Edit source").click();
  assert.equal(await sourceTab.getAttribute("aria-selected"), "true");
  assert.match(await page.locator("#current-file").textContent(), /single_sig\.ark$/);
  assert.match(await page.evaluate(() => window.monaco.editor.getEditors()[0].getValue()), /contract EditedSingleSig/);
  assert.ok(await page.evaluate(() => window.monaco.editor.getEditors()[0].getModel().canUndo()));
  await studioTab.click();
  page.on("dialog", recordDialog);
  await button("Back to graph draft").click();
  await guide.getByText("Step 1 of 7", { exact: true }).waitFor();
  await step("Add first spend").waitFor();
  await node("actor Actor1").waitFor();
  assert.equal(await studio.locator(".flow-card--transition").count(), 0);
  assert.equal(await step("Replace draft and start").count(), 0);
  page.off("dialog", recordDialog);
  assert.deepEqual(dialogs, []);
  assert.equal(await button("Export project").count(), 0);
  await projectMenu.press("Enter");
  await button("Load sample").waitFor();
  await projectMenu.press("Escape");
  await button("Load sample").waitFor({ state: "hidden" });
  page.once("dialog", (dialog) => dialog.accept());
  await clickProject("Load sample");
  await guide.waitFor({ state: "hidden" });
  await node("transition fill").waitFor();
  await compileReady.waitFor();
  await button("Expand code panel").click();
  assert.equal(await sourceTab.getAttribute("aria-selected"), "false");
  assert.equal(await studio.locator("iframe").count(), 0);
  assert.equal(await page.evaluate(() => location.pathname), prefix);
  assert.ok(await page.locator('header img[alt="Arkade"]').evaluate((img) => img.complete && img.naturalWidth > 0));
  await button("Contract actor").click();
  const graphActorPicker = studio.getByRole("region", { name: "Add actor", exact: true });
  await graphActorPicker.getByRole("button", { name: "New contract", exact: true }).waitFor();
  const graphActorFile = graphActorPicker.getByLabel("Contract file", { exact: true });
  const actorFiles = await graphActorFile.locator("option").evaluateAll((options) => options.map(({ value }) => value));
  assert.ok(actorFiles.includes("htlc/htlc.ark") && actorFiles.includes("option/option_vault.ark"));
  await graphActorFile.selectOption("layerzero/receive_marker.ark");
  await graphActorPicker.getByRole("button", { name: "Add with placeholders", exact: true }).click();
  await graphActorPicker.waitFor({ state: "hidden" });
  const graphCanvas = studio.getByRole("region", { name: "Transaction graph", exact: true });
  const receiveMarker = graphCanvas.getByLabel("Graph source actor ReceiveMarker", { exact: true });
  await receiveMarker.getByText("Parameters pending", { exact: true }).waitFor();
  await node("actor Escrow").waitFor({ state: "visible" });
  await node("transition fill").waitFor({ state: "visible" });
  assert.equal(await sourceProject.isVisible(), false);
  await compileReady.waitFor();
  const graphSourceInspector = studio.getByLabel("Source actor inspector", { exact: true });
  const graphSourceAction = (name) => graphSourceInspector.getByRole("button", { name, exact: true });
  await graphSourceAction("Edit actor setup").click();
  await graphActorPicker.getByLabel("oappReceiveScriptHash", { exact: true }).fill("11".repeat(32));
  await graphActorPicker.getByLabel("oappCtrlAssetId", { exact: true }).fill(JSON.stringify({ txid: "22".repeat(32), gidx: 0 }));
  await graphActorPicker.getByRole("button", { name: "Save actor", exact: true }).click();
  await graphActorPicker.waitFor({ state: "hidden" });
  assert.equal(await receiveMarker.getByText("Parameters pending", { exact: true }).count(), 0);

  const pane = graphCanvas.locator(".react-flow__pane");
  const dropPoint = { x: 25, y: 25 };
  await button("Contract actor").dragTo(pane, { targetPosition: dropPoint });
  const dropBounds = await pane.boundingBox();
  await graphActorFile.selectOption("single_sig/single_sig.ark");
  await graphActorPicker.getByRole("button", { name: "Add with placeholders", exact: true }).click();
  const importedSig = graphCanvas.getByLabel("Graph source actor EditedSingleSig", { exact: true });
  await importedSig.waitFor();
  const importedBounds = await importedSig.boundingBox();
  assert.ok(dropBounds && importedBounds);
  assert.ok(Math.abs(importedBounds.x - dropBounds.x - dropPoint.x) < 3);
  assert.ok(Math.abs(importedBounds.y - dropBounds.y - dropPoint.y) < 3);
  await studio.getByLabel("Recipient contract", { exact: true }).selectOption({ label: "ReceiveMarker (layerzero/receive_marker.ark, actor 1)" });
  await graphSourceAction("Connect output").click();
  const plannedLink = graphCanvas.getByLabel("Planned output spend · 330 sats", { exact: true });
  await plannedLink.waitFor();

  await button("Contract actor").click();
  await graphActorFile.selectOption("escrow/escrow.ark");
  await graphActorPicker.getByRole("button", { name: "Add with placeholders", exact: true }).click();
  const importedEscrow = node("source actor Escrow");
  await importedEscrow.getByText("Parameters pending", { exact: true }).waitFor();
  await graphSourceAction("Edit actor setup").click();
  const program = "33".repeat(32);
  await graphActorPicker.getByLabel("partyAScript", { exact: true }).fill(JSON.stringify({ program, version: 1 }));
  await graphActorPicker.getByRole("button", { name: "Save actor", exact: true }).click();
  await graphActorPicker.waitFor({ state: "hidden" });
  assert.ok(await importedEscrow.getByText("Parameters pending", { exact: true }).isVisible());
  assert.match(await graphSourceInspector.textContent(), new RegExp(program));
  const spendPath = graphSourceInspector.getByLabel("Source spend path", { exact: true });
  await spendPath.waitFor();
  assert.deepEqual(await spendPath.locator("option").evaluateAll((options) => options.map(({ value }) => value).sort()),
    ["cancel", "complete", "unilateral"]);
  const transitions = graphCanvas.locator(".flow-card--transition");
  const transitionCount = await transitions.count();
  await studio.getByRole("complementary", { name: "Graph primitives and outline" })
    .getByRole("button", { name: "Inspect source spends", exact: true }).click();
  await graphSourceInspector.locator('select[aria-label="Source spend path"]:focus').waitFor();
  assert.equal(await transitions.count(), transitionCount);
  for (const path of ["complete", "cancel", "unilateral"]) {
    await spendPath.selectOption(path);
    assert.equal(await graphSourceInspector.getByLabel("Recipient contract", { exact: true }).count(), 0);
  }
  await graphSourceAction("Remove source actor").click();
  await importedEscrow.waitFor({ state: "hidden" });
  await importedSig.click();
  await graphSourceAction("Remove source actor").click();
  await importedSig.waitFor({ state: "hidden" });
  await plannedLink.waitFor({ state: "hidden" });
  await receiveMarker.click();
  await graphSourceAction("Remove source actor").click();
  await receiveMarker.waitFor({ state: "hidden" });
  await node("actor Escrow").waitFor({ state: "visible" });
  await node("actor Escrow").press("Enter");
  await itemAction("Add spend").waitFor();
  await node("transition fill").press("Space");
  await itemAction("Route output").waitFor();
  if (process.env.PLAYGROUND_SCREENSHOT_PATH) await page.screenshot({ path: process.env.PLAYGROUND_SCREENSHOT_PATH });

  assert.match(await code.textContent(), /contract Escrow/);
  const lines = studio.locator(".code-line");
  assert.ok((await lines.nth(2).boundingBox()).y > (await lines.first().boundingBox()).y);
  const download = page.waitForEvent("download");
  await clickProject("Export project");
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
  await clickProject("Open in source editor");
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
  await page.evaluate(() => {
    const editor = window.monaco.editor.getEditors()[0];
    editor.setValue(`pragma arkade ^0.1.0;\n${editor.getValue()}`);
  });
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await node("transition recovered_fill").waitFor();
  await node("transition recovered_fill").click();
  assert.equal(await functionName.inputValue(), "recovered_fill");
  await functionName.fill("fill");
  await node("transition fill").waitFor();
  await compileReady.waitFor();
  assert.equal(await sourceProject.isVisible(), false);

  await clickProject("Browse Explorer files");
  await sourceProject.getByRole("heading", { name: "Explorer sources", exact: true }).waitFor();
  const explorerEntry = sourceProject.getByLabel("Entry file");
  assert.match(await explorerEntry.inputValue(), /(?:^|\/)OrderBook\.ark$/);
  const explorerEntries = await explorerEntry.locator("option").evaluateAll((options) => options.map(({ value }) => value));
  assert.ok(explorerEntries.some((path) => /(?:^|\/)Escrow\.ark$/.test(path)));
  for (const path of ["single_sig/single_sig.ark", "htlc/htlc.ark", "option/option_vault.ark"]) {
    assert.ok(explorerEntries.includes(path), `${path} is available from the Explorer`);
  }
  await explorerEntry.selectOption("option/option_vault.ark");
  await sourceProject.getByRole("heading", { name: "OptionVault", exact: true }).waitFor();
  await button("Edit source").click();
  assert.equal(await page.locator("#current-file").textContent(), "option/option_vault.ark");
  await studioTab.click();
  await button("Back to graph draft").click();
  await node("transition fill").waitFor();

  await node("actor FilledEscrow").click();
  assert.equal(await itemAction("Simulate spend").count(), 0);
  await node("transition fill").click();
  assert.ok(await paletteExit.isDisabled());
  const amount = studio.getByLabel("Output 0 satoshis", { exact: true });
  await amount.fill("4001");
  await studio.getByLabel("Satoshi balance").getByText("Remove 1 sat from outputs").waitFor();
  await studio.locator(".compiler-status.invalid").waitFor();
  assert.ok(await itemAction("Simulate spend").isDisabled());
  await projectMenu.click();
  assert.ok(await button("Export project").isDisabled());
  await projectMenu.click();
  assert.equal(await code.count(), 0);
  assert.equal(await studio.locator(".flow-card--transition.has-issue").count(), 1);
  await studio.getByRole("button", { name: /Diagnostics/ }).click();
  await studio.locator(".diagnostic-list").getByText(/Satoshis must balance/).waitFor();
  await amount.fill("4000");
  await compileReady.waitFor();

  await itemAction("Simulate spend").click();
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
  await itemAction("Simulate exit").click();
  await run.click();
  await outcome.getByText("Simulation passed").waitFor();
  await studio.getByLabel("Seconds since mock confirmation", { exact: true }).fill("1");
  await run.click();
  await outcome.getByText("Simulation failed").waitFor();
  await button("Close simulation").click();

  await button("Contract actor").dragTo(studio.locator(".react-flow__pane"), { targetPosition: { x: 25, y: 25 } });
  await graphActorPicker.getByRole("button", { name: "New contract", exact: true }).click();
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
  const chooser = page.waitForEvent("filechooser");
  await clickProject("Import graph");
  await (await chooser).setFiles({ name: "slow.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(graph)) });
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

  await clickProject("Open .ark project");
  await sourceProject.getByLabel("Arkade files").setInputFiles(fileURLToPath(new URL("../examples/single_sig/single_sig.ark", root)));
  await sourceProject.getByRole("heading", { name: "SingleSig", exact: true }).waitFor();
  await sourceProject.getByLabel("Arkade project folder").setInputFiles(fileURLToPath(new URL("../examples/option/", root)));
  await sourceProject.getByLabel("Entry file").selectOption("option/option_vault.ark");
  await sourceProject.getByRole("heading", { name: "OptionVault", exact: true }).waitFor();
  await button("Edit source").click();
  assert.match(await page.locator("#current-file").textContent(), /option_vault\.ark$/);
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await sourceProject.getByRole("heading", { name: "OptionVault", exact: true }).waitFor();
  const sourceEntry = await sourceProject.getByLabel("Entry file").inputValue();
  await sourceProject.getByLabel("Entry file").selectOption(sourceEntry.replace("option_vault", "option_intent"));
  await sourceTab.click();
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await sourceProject.getByRole("heading", { name: "OptionVault", exact: true }).waitFor();
  await button("Back to graph draft").click();
  await node("transition fill").waitFor();
  page.once("dialog", (dialog) => dialog.dismiss());
  await clickProject("New graph");
  await node("transition fill").waitFor();
  page.once("dialog", (dialog) => dialog.accept());
  await clickProject("New graph");
  await node("actor Actor1").waitFor();
  assert.equal(await node("actor Escrow").count(), 0);
  await paletteExit.click();
  await studio.getByLabel("Exit key", { exact: true }).waitFor();
  await node("actor Actor1").click();
  await button("Add first spend").click();
  await node("transition spend1").waitFor();
  await compileReady.waitFor();
  await itemAction("Simulate spend").click();
  await run.click();
  await outcome.getByText("Simulation passed").waitFor();

  await sourceTab.click();
  await page.getByRole("button", { name: "Open in Studio" }).click();
  await sourceProject.getByRole("button", { name: "Walkthrough", exact: true }).click();
  const outputRouting = studio.getByLabel("Output 0 routing", { exact: true });
  const waitForOutputRoutingFocus = () => page.waitForFunction(() => document.getElementById("studio-host").shadowRoot.activeElement
    ?.getAttribute("aria-label") === "Output 0 routing");
  await guide.getByRole("heading", { name: "Build a contract chain", exact: true }).waitFor();
  await step("Close walkthrough").click();
  await node("transition spend1").waitFor();
  await clickProject("Walkthrough");
  page.on("dialog", recordDialog);
  await step("Replace draft and start").click();
  page.off("dialog", recordDialog);
  assert.deepEqual(dialogs, []);
  await guide.getByText("Step 1 of 7", { exact: true }).waitFor();
  await node("transition spend1").waitFor({ state: "hidden" });
  await button("Expand code panel").click();

  for (const [order, spend, recipient] of [["first", "spend1", "Actor2"], ["second", "spend2", "Actor3"]]) {
    await step(order === "first" ? "Add first spend" : "Add second spend").click();
    await node(`transition ${spend}`).waitFor();
    await step("Add next contract").click();
    await step(`Select ${order} spend`).click();
    await waitForOutputRoutingFocus();
    await outputRouting.selectOption({ label: "New contract state" });
    await studio.getByLabel("Output 0 recipient", { exact: true }).selectOption({ label: recipient });
    await compileReady.waitFor();
    assert.ok((await code.textContent()).includes(`new ${recipient}(owner)`));
  }
  for (const [order, spend] of [["first", "spend1"], ["second", "spend2"]]) {
    await step(`Simulate ${order} spend`).click();
    await studio.locator(".simulation-panel").getByRole("heading", { name: spend, exact: true }).waitFor();
    await run.click();
    await outcome.getByText("Simulation passed").waitFor();
    await button("Close simulation").click();
  }
  await step("Finish walkthrough").click();
  await guide.waitFor({ state: "hidden" });
  await node("transition spend2").waitFor();

  await node("actor Actor3").press("Enter");
  await itemAction("Add spend").waitFor();
  assert.equal(await itemAction("Add spend").getAttribute("aria-keyshortcuts"), "A");
  const contractName = studio.getByLabel("Contract name", { exact: true });
  await contractName.press("End");
  await contractName.press("a");
  assert.equal(await contractName.inputValue(), "Actor3a");
  assert.equal(await node("transition spend3").count(), 0);
  await contractName.fill("Actor3");
  await node("actor Actor3").press("a");
  await node("transition spend3").waitFor();
  await itemAction("Route output").click();
  await waitForOutputRoutingFocus();
  await compileReady.waitFor();
  await node("transition spend3").press("s");
  await studio.locator(".simulation-panel").getByRole("heading", { name: "spend3", exact: true }).waitFor();
  await page.goto(`${url}?view=studio`);
  await node("transition spend3").waitFor();
  assert.equal(await guide.isVisible(), false);

  await button("spend1").click();
  await button("Add output").click();
  await studio.getByLabel("Output 1 routing", { exact: true }).selectOption({ label: "New contract state" });
  await studio.getByLabel("Output 1 recipient", { exact: true }).selectOption({ label: "Actor2" });
  const outputPath = (slot) => studio.locator(`[data-id="transition:spend-1:out-${slot}"] .react-flow__edge-path`);
  const outputLabel = (slot) => studio.locator(".flow-edge-label.is-selected").filter({ hasText: new RegExp(`^Out ${slot}$`) });
  const [path0, path1] = await Promise.all([outputPath(0).getAttribute("d"), outputPath(1).getAttribute("d")]);
  assert.ok(path0 && path1 && path0 !== path1, "outputs to Actor2 must be drawn as distinct paths");
  const [label0, label1] = await Promise.all([0, 1].map((slot) =>
    outputLabel(slot).evaluate((label) => getComputedStyle(label).transform),
  ));
  assert.notEqual(label0, label1, "outputs to Actor2 must have distinct label positions");
  assert.deepEqual(unexpected, []);

  const mobile = await browser.newPage({ viewport: { width: 390, height: 848 } });
  await mobile.addInitScript(() => localStorage.setItem("arkade-studio-v1", "{invalid"));
  await mobile.goto(`${url}?view=studio`);
  await mobile.locator("#studio-host .unsaved-status").waitFor();
  assert.equal(await mobile.evaluate(() => localStorage.getItem("arkade-studio-v1")), "{invalid");
  mobile.once("dialog", (dialog) => dialog.accept());
  await mobile.locator("#studio-host .project-menu summary").click();
  await mobile.getByRole("button", { name: "Load sample", exact: true }).click();
  await mobile.locator("#studio-host .unsaved-status").waitFor({ state: "hidden" });
  assert.equal(await mobile.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v1")).version), 1);
  assert.equal(await mobile.locator(".playground-header").evaluate((header) => header.scrollWidth), 390);
  assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth), 390);
  const mobileStudio = await mobile.locator("#studio-host .studio").boundingBox();
  assert.ok(mobileStudio);
  await mobile.mouse.move(mobileStudio.x + 5, mobileStudio.y + 10);
  await mobile.mouse.wheel(0, 4000);
  await mobile.waitForFunction(() => {
    const workspace = document.getElementById("studio-host").shadowRoot.querySelector(".studio");
    return workspace.scrollTop > 0 && workspace.querySelector(".properties").getBoundingClientRect().bottom
      <= workspace.getBoundingClientRect().bottom + 1;
  });

  const recovered = await browser.newPage();
  const recoveryErrors = [];
  recovered.on("pageerror", (error) => recoveryErrors.push(error.message));
  const savedSource = "contract MovedSingleSig(pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";
  const savedWorkspace = {
    projects: { studio: { name: "Studio", files: { "MovedSingleSig.ark": savedSource } } },
    examples: {},
    defaults: {
      projects: { layerzero: {}, option: {}, bonds: {}, constant_product: {} },
      examples: { single_sig: {}, htlc: {}, escrow: {}, swap: {} },
    },
  };
  await recovered.addInitScript((workspace) => localStorage.setItem("arkade-playground", JSON.stringify(workspace)), savedWorkspace);
  await recovered.goto(`${url}?view=studio`);
  await recovered.getByRole("region", { name: "Contract chain walkthrough" }).getByText("Step 1 of 7", { exact: true }).waitFor();
  await recovered.getByRole("tab", { name: "Source editor" }).click();
  await recovered.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  assert.equal(await recovered.locator("#current-file").textContent(), "studio/MovedSingleSig.ark");
  assert.equal(await recovered.evaluate(() => window.monaco.editor.getEditors()[0].getValue()), savedSource);
  assert.deepEqual(await recovered.evaluate(() => JSON.parse(localStorage.getItem("arkade-playground"))), savedWorkspace);
  assert.deepEqual(recoveryErrors, []);

  const planner = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  const planningErrors = [];
  planner.on("pageerror", (error) => planningErrors.push(error.message));
  const plan = planner.getByRole("region", { name: "Source project" });
  const planButton = (name) => plan.getByRole("button", { name, exact: true });
  const selectSpend = (name) => plan.getByLabel(`Spend path ${name}`, { exact: true }).click();
  const planStudio = planner.getByRole("tab", { name: "Studio" });
  const readSource = () => planner.evaluate(() => window.monaco.editor.getEditors()[0].getValue());
  await planner.goto(url);
  await planner.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  const originalSingleSig = await readSource();
  const originalHtlc = await readFile(new URL("../examples/htlc/htlc.ark", root), "utf8");
  await planner.getByRole("button", { name: "Open in Studio" }).click();
  await selectSpend("spend");
  await plan.getByLabel("Recipient contract", { exact: true }).selectOption("htlc/htlc.ark");
  const pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  async function fillHtlcFields(panel) {
    for (const [field, value] of Object.entries({
      sender: pubkey, receiver: pubkey, preimageHash: "01".repeat(20), refundTime: "1800000000",
    })) {
      await panel.getByLabel(field, { exact: true }).fill(value);
    }
  }
  await fillHtlcFields(plan);
  await plan.getByLabel("Output satoshis", { exact: true }).fill("750");
  await planButton("Connect output").click();
  const destination = planButton("Planned output to HTLC");
  await destination.click();
  assert.equal(await plan.getByLabel("Entry file").inputValue(), "htlc/htlc.ark");
  await selectSpend("claim");
  const planInspector = plan.getByLabel("Source inspector");
  await planInspector.getByText(/OP_INSPECTOUTPUTSCRIPTPUBKEY/).waitFor();
  assert.match(await planInspector.textContent(), /<CONTRACT:SingleSig\(<receiver>\)>/);
  assert.equal(await plan.getByLabel("Recipient contract", { exact: true }).count(), 0);
  await planButton("Edit source").click();
  assert.equal((await readSource()).replaceAll("\r\n", "\n"), originalHtlc.replaceAll("\r\n", "\n"));
  await planStudio.click();

  await planButton("Add actor").click();
  const sourceActorPicker = planner.getByRole("region", { name: "Add actor", exact: true });
  await sourceActorPicker.getByLabel("Contract file", { exact: true }).selectOption("htlc/htlc.ark");
  await sourceActorPicker.getByRole("button", { name: "Add with placeholders", exact: true }).click();
  await sourceActorPicker.waitFor({ state: "hidden" });
  const pendingActor = planInspector.getByText("Parameters pending", { exact: true });
  await pendingActor.waitFor();

  await plan.getByLabel("Entry file").selectOption("single_sig/single_sig.ark");
  await selectSpend("spend");
  await destination.waitFor();
  assert.equal(await plan.getByLabel("Output satoshis", { exact: true }).inputValue(), "750");
  assert.equal(await plan.getByLabel("sender", { exact: true }).inputValue(), pubkey);
  const recipient = plan.getByLabel("Recipient contract", { exact: true });
  const actorRecipient = await recipient.locator('option[value^="actor:"]').getAttribute("value");
  assert.ok(actorRecipient);
  await recipient.selectOption(actorRecipient);
  await planButton("Update output route").click();
  await destination.waitFor({ state: "hidden" });
  await planButton("Open actor HTLC").click();
  await pendingActor.waitFor();
  await planButton("Edit actor setup").click();
  await fillHtlcFields(sourceActorPicker);
  await sourceActorPicker.getByRole("button", { name: "Save actor", exact: true }).click();
  await sourceActorPicker.waitFor({ state: "hidden" });
  const configuredActor = planInspector.getByRole("heading", { name: "Configured actor", exact: true });
  await configuredActor.waitFor();
  assert.match(await planInspector.textContent(), /1800000000/);
  await planButton("Edit source").click();
  await planner.evaluate(() => {
    const editor = window.monaco.editor.getEditors()[0];
    editor.setValue(editor.getValue().replaceAll("function refund(", "function refund_live(")
      .replace("tweak(operator, refund)", "tweak(operator, refund_live)"));
  });
  await planStudio.click();
  await plan.getByLabel("Spend path refund_live", { exact: true }).waitFor();
  await configuredActor.waitFor();
  assert.match(await planInspector.textContent(), /1800000000/);

  await plan.getByLabel("Entry file").selectOption("single_sig/single_sig.ark");
  await selectSpend("spend");
  await plan.locator(".react-flow__edge.source-route").waitFor();
  assert.equal(await recipient.inputValue(), actorRecipient);
  assert.equal(await plan.getByLabel("Output satoshis", { exact: true }).inputValue(), "750");
  assert.equal(await plan.getByLabel("sender", { exact: true }).inputValue(), pubkey);
  await planButton("Remove output route").click();
  await plan.locator(".react-flow__edge.source-route").waitFor({ state: "hidden" });
  await planButton("Edit source").click();
  assert.equal(await readSource(), originalSingleSig);
  assert.deepEqual(planningErrors, []);
});
