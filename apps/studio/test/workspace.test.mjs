import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, before, test } from "node:test";
import { strFromU8, unzipSync } from "fflate";
import { key, openStudio, prefix, startPlayground } from "./harness.mjs";

let playground;
before(async () => { playground = await startPlayground(); });
after(() => playground.close());
const options = { timeout: 90_000 };
const setSource = (page, text) => page.evaluate((value) => {
  const active = window.monaco.editor.getEditors()[0];
  active.executeEdits("test", [{ range: active.getModel().getFullModelRange(), text: value }]);
  active.pushUndoStop();
}, text);
const source = (page) => page.evaluate(() => window.monaco.editor.getEditors()[0].getValue());
const editSource = async (page, from, to) => setSource(page, (await source(page)).replace(from, to));
const project = async ({ studio }, name) => {
  await studio.locator("summary", { hasText: "Project" }).click();
  await studio.getByRole("group", { name: "Project actions" }).getByRole("button", { name }).click();
};
const hashOf = (text) => /"codeHash": "([^"]+)"/.exec(text)?.[1];

test("host integration: no iframe, deploy prefix kept, logo loads, ?view=studio deep link", options, async () => {
  const { page, studio, tab, errors } = await openStudio(playground);
  assert.equal(await studio.locator("iframe").count(), 0);
  assert.equal(await page.evaluate(() => location.pathname), prefix);
  assert.equal(new URL(page.url()).searchParams.get("view"), "studio");
  assert.ok(await page.locator('header img[alt="Arkade"]').evaluate((img) => img.complete && img.naturalWidth > 0));
  await page.goto(`${playground.url}?view=studio`);
  await studio.locator(".workspace").waitFor();
  assert.equal(await tab("Studio").getAttribute("aria-selected"), "true");
  assert.equal(await page.evaluate(() => location.pathname), prefix);
  assert.deepEqual(await page.evaluate(async () => {
    const { mountStudio } = await import(new URL("studio/studio.js", document.baseURI).href);
    const host = document.createElement("div");
    const options = { compiler: null, openInEditor() {}, addSources: () => "", revealSource: () => false };
    return [() => { throw new Error("no sources"); }, () => ({ entry: "", files: {}, entries: [] })].map((explorerSources) => {
      try { mountStudio(host, { ...options, explorerSources }); return "mounted"; } catch (error) { return error.message; }
    });
  }), ["no sources", "mounted"]);
  assert.deepEqual(errors, []);
});

test("compiler settings are shared: Optimize and the codeHash match the host", options, async () => {
  const { page, studio, toolbar, tab, drawer, addContract, compiled, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await compiled();
  await drawer("Artifact JSON").click();
  const code = studio.locator(".code-content");
  await code.filter({ hasText: '"optimize": true' }).waitFor();
  const studioHash = hashOf(await code.textContent());
  assert.ok(studioHash);

  await toolbar.getByRole("button", { name: /^Edit source/ }).click();
  assert.equal(await tab("Source editor").getAttribute("aria-selected"), "true");
  await page.getByRole("button", { name: "Compile", exact: true }).click();
  const output = await page.waitForFunction(() => {
    const json = window.monaco.editor.getEditors().find((item) => item.getContainerDomNode().id === "json-output");
    return json?.getValue().includes('"contractName": "SingleSig"') && JSON.parse(json.getValue());
  });
  assert.equal((await output.jsonValue()).codeHash, studioHash);

  await tab("Studio").click();
  await page.getByRole("switch", { name: "Optimize" }).uncheck();
  await code.filter({ hasText: '"optimize": false' }).waitFor();
  assert.deepEqual(errors, []);
});

test("source edits reflect live and keep the editor's undo history", options, async () => {
  const { page, studio, props, toolbar, tab, addContract, editor, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await studio.getByRole("button", { name: "Spend path spend of SingleSig, operator-enforced" }).click();
  await props.getByRole("heading", { name: "SingleSig.spend" }).waitFor();
  await toolbar.getByRole("button", { name: /^Go to source/ }).click();
  await editSource(page, "function spend(", "function pay(");
  await tab("Studio").click();
  await studio.getByRole("button", { name: "Spend path pay of SingleSig, operator-enforced" }).waitFor();
  assert.equal(await studio.getByRole("button", { name: "Spend path spend of SingleSig, operator-enforced" }).count(), 0);
  // A path the source no longer declares cannot stay selected, so the selection falls back to its contract.
  await props.getByRole("heading", { name: "SingleSig", exact: true }).waitFor();
  await toolbar.getByRole("button", { name: /^Spend…/ }).waitFor();
  assert.equal((await editor()).canUndo, true);
  assert.deepEqual(errors, []);
});

test("persistence: an unreadable draft is kept until the graph changes; a valid one survives reload", options, async () => {
  const stored = (page) => page.evaluate(() => localStorage.getItem("arkade-studio-v2"));
  const broken = await openStudio(playground, { init: () => localStorage.setItem("arkade-studio-v2", "{invalid") });
  await broken.studio.locator(".unsaved-status").getByText(/^Draft not saved\./).waitFor();
  assert.equal(await stored(broken.page), "{invalid");
  await broken.studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await broken.picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await broken.page.waitForFunction(() => { try { return JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.version === 2; } catch { return false; } });
  await broken.studio.locator(".unsaved-status").waitFor({ state: "hidden" });
  assert.deepEqual(broken.errors, []);

  const { page, props, node, addContract, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await props.getByRole("heading", { name: "SingleSig", exact: true }).waitFor();
  const before = await stored(page);
  await page.reload();
  await node("Contract SingleSig").waitFor();
  await props.getByRole("heading", { name: "SingleSig", exact: true }).waitFor();
  assert.equal(await stored(page), before);
  assert.deepEqual(errors, []);
});

test("save, open and export: the archive lists and holds the project, and a saved graph reopens", options, async () => {
  const session = await openStudio(playground);
  const { page, studio, node, example, errors } = session;
  await example("Escrow + OrderBook");
  await project(session, "Export project…");
  const dialog = studio.getByRole("dialog", { name: "Export project" });
  const listed = await dialog.locator(".export-list code").allInnerTexts();
  assert.deepEqual(listed, ["studio.json", "graph-ir.json", "source/", "imported/", "artifacts/", "fixtures.json"]);
  const archive = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download archive" }).click();
  const exported = await archive;
  assert.equal(exported.suggestedFilename(), "arkade-studio-project.zip");
  const files = unzipSync(new Uint8Array(await readFile(await exported.path())));
  const json = (name) => JSON.parse(strFromU8(files[name]));
  assert.equal(json("studio.json").version, 2);
  assert.ok(json("graph-ir.json").transitions.some(({ id }) => id === "atomic-fill"));
  assert.match(strFromU8(files["source/OrderBook.ark"]), /Graph transition: atomic-fill/);
  assert.equal(json("artifacts/Escrow.json").contracts.FilledEscrow, json("artifacts/FilledEscrow.json").codeHash);
  assert.ok(json("fixtures.json").scenario);
  await dialog.waitFor({ state: "hidden" });

  const saving = page.waitForEvent("download");
  await project(session, "Save graph file");
  const saved = await saving;
  assert.equal(saved.suggestedFilename(), "studio.json");
  const buffer = await readFile(await saved.path());

  page.once("dialog", (prompt) => prompt.accept());
  await project(session, "New graph");
  await studio.locator('[data-node-kind="card"]').first().waitFor({ state: "detached" });
  assert.equal(await studio.locator(".react-flow__node").count(), 0);
  await studio.locator('input[type=file][accept=".json,application/json"]').setInputFiles({ name: "studio.json", mimeType: "application/json", buffer });
  await node("Transaction step fill").waitFor();
  assert.deepEqual(errors, []);
});

test("dialog discipline: one confirm to replace a graph, none for an empty one", options, async () => {
  const { page, studio, node, errors } = await openStudio(playground);
  const dialogs = [];
  page.on("dialog", async (dialog) => { dialogs.push(dialog.message()); await dialog.dismiss(); });
  const load = async (title) => {
    await studio.locator("summary", { hasText: "Examples" }).click();
    await studio.getByRole("button", { name: new RegExp(`^${title.replace(/[+]/g, "\\+")}`) }).click();
  };
  await load("Escrow + OrderBook");
  await node("Transaction step fill").waitFor();
  assert.deepEqual(dialogs, []);
  await load("Packet counter");
  assert.equal(dialogs.length, 1);
  await node("Transaction step fill").waitFor();
  assert.equal(await node("Transaction step increment #1").count(), 0);
  assert.deepEqual(errors, []);
});

test("keyboard: Project menu, node shortcuts, menus, and inputs that keep their letters", options, async () => {
  const { page, studio, props, toolbar, node, addContract, compiled, settle, errors } = await openStudio(playground);
  const summary = studio.locator("summary", { hasText: "Project" });
  const items = studio.getByRole("group", { name: "Project actions" });
  await summary.focus();
  await summary.press("Enter");
  await items.getByRole("button", { name: "Save graph file" }).waitFor();
  await items.getByRole("button", { name: "Save graph file" }).focus();
  await page.keyboard.press("Escape");
  await items.getByRole("button", { name: "Save graph file" }).waitFor({ state: "hidden" });
  assert.equal(await summary.evaluate((el) => el.getRootNode().activeElement === el), true);

  await addContract("single_sig.ark");
  await compiled();
  const card = node("Contract SingleSig");
  await card.press("Escape");
  await toolbar.waitFor({ state: "hidden" });
  await card.focus();
  await card.press("Enter");
  const spend = toolbar.getByRole("button", { name: /^Spend…/ });
  assert.equal(await spend.getAttribute("aria-keyshortcuts"), "S");
  await card.press("s");
  const menu = studio.getByRole("menu", { name: "Spend SingleSig through" });
  const first = menu.getByRole("menuitem").first();
  await first.waitFor();
  const focused = () => menu.evaluate((list) => list.getRootNode().activeElement?.textContent);
  const start = await focused();
  await page.keyboard.press("ArrowDown");
  assert.notEqual(await focused(), start);
  await page.keyboard.press("Escape");
  await menu.waitFor({ state: "hidden" });

  const field = props.getByLabel("user", { exact: true });
  await field.fill("");
  await field.press("s");
  assert.equal(await field.inputValue(), "s");
  assert.equal(await menu.count(), 0);

  await card.click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await menu.getByRole("menuitem", { name: /^spend/ }).click();
  const step = node("Transaction step spend");
  await step.waitFor();
  await compiled();
  await settle();
  await step.focus();
  await step.press("s");
  await props.getByRole("button", { name: "Run simulation" }).waitFor();
  assert.deepEqual(errors, []);
});

test("drag: palette drop places at the pointer, dragging leaves other nodes alone, positions stick", options, async () => {
  const init = () => {
    let previous;
    window.dragTracking = { active: false, unrelatedUpdates: 0, observed: false };
    window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
      supportsFiber: true,
      inject: () => 1,
      onCommitFiberRoot(_, root) {
        const visit = (fiber) => {
          for (; fiber; fiber = fiber.sibling) {
            const props = fiber.memoizedProps;
            if (props?.type === "card" && props.data?.title === "OrderBook") {
              window.dragTracking.observed = true;
              if (window.dragTracking.active && props.data !== previous) window.dragTracking.unrelatedUpdates++;
              previous = props.data;
            }
            visit(fiber.child);
          }
        };
        visit(root.current);
      },
      onCommitFiberUnmount() {},
      onPostCommitFiberRoot() {},
    };
  };
  const { page, studio, picker, node, example, settle, errors } = await openStudio(playground, { init });
  await example("Escrow + OrderBook");
  const escrow = node("Contract Escrow");
  await escrow.click();
  await settle();
  const start = await escrow.boundingBox();
  const title = await escrow.locator(".flow-card__title").boundingBox();
  const [x, y] = [title.x + 10, title.y + 6];
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + 12, y + 6, { steps: 3 });
  await page.evaluate(() => { window.dragTracking.active = true; });
  await page.mouse.move(x + 60, y + 40, { steps: 12 });
  await page.evaluate(() => new Promise(requestAnimationFrame));
  const moved = await escrow.boundingBox();
  assert.ok(moved.x > start.x + 40, `Escrow moved from ${start.x} to ${moved.x}`);
  assert.deepEqual(await page.evaluate(() => window.dragTracking), { active: true, unrelatedUpdates: 0, observed: true });
  await page.evaluate(() => { window.dragTracking.active = false; });
  await page.mouse.up();

  await node("Contract OrderBook").click();
  await settle();
  const after = await escrow.boundingBox();
  assert.ok(Math.abs(after.x - moved.x) < 1 && Math.abs(after.y - moved.y) < 1, `Escrow went back from ${moved.x},${moved.y} to ${after.x},${after.y}`);

  const pane = studio.locator(".react-flow__pane");
  const drop = { x: 40, y: 40 };
  await studio.getByRole("complementary", { name: "Add and apply" }).getByRole("button", { name: "Add contract", exact: true })
    .dragTo(pane, { targetPosition: drop });
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  const placed = await node("Contract Vault1").boundingBox();
  const bounds = await pane.boundingBox();
  assert.ok(Math.abs(placed.x - bounds.x - drop.x) <= 6 && Math.abs(placed.y - bounds.y - drop.y) <= 6,
    `dropped at ${drop.x},${drop.y}; placed at ${placed.x - bounds.x},${placed.y - bounds.y}`);
  assert.deepEqual(errors, []);
});

test("responsive: nothing scrolls sideways at 390px and the inspector is reachable", options, async () => {
  const { page, studio, props, addContract, errors } = await openStudio(playground, { viewport: { width: 390, height: 848 } });
  await addContract("single_sig.ark");
  await props.getByRole("heading", { name: "SingleSig", exact: true }).waitFor({ state: "attached" });
  assert.ok(await page.locator(".playground-header").evaluate((header) => header.scrollWidth) <= 390);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth) <= 390);
  const area = await studio.locator(".studio").boundingBox();
  await page.mouse.move(area.x + 5, area.y + 10);
  await page.mouse.wheel(0, 4000);
  await page.waitForFunction(() => {
    const workspace = document.getElementById("studio-host").shadowRoot.querySelector(".studio");
    return workspace.scrollTop > 0 && workspace.querySelector(".properties").getBoundingClientRect().bottom <= workspace.getBoundingClientRect().bottom + 1;
  });
  assert.deepEqual(errors, []);
});

test("errors stay local: a broken source shows on its card and in Problems, then recovers", options, async () => {
  const { page, studio, toolbar, tab, status, addContract, compiled, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await compiled();
  const ready = (await status.innerText()).trim();
  await toolbar.getByRole("button", { name: /^Edit source/ }).click();
  const original = await source(page);
  await setSource(page, original.replace(/}\s*$/, ""));
  await tab("Studio").click();
  await status.filter({ hasText: "Graph has errors" }).waitFor();
  await studio.locator('[data-node-kind="card"]').getByLabel("Has errors").waitFor();
  await studio.getByRole("tab", { name: /^Problems/ }).click();
  await studio.locator(".diagnostic-item.error").first().waitFor();

  await tab("Source editor").click();
  await setSource(page, original);
  await tab("Studio").click();
  await compiled();
  assert.equal((await status.innerText()).trim(), ready);
  assert.equal(await studio.locator(".diagnostic-item.error").count(), 0);
  assert.deepEqual(errors, []);
});

test("drag: the first contract dropped on an empty canvas stays under the pointer", options, async () => {
  const { studio, picker, node, errors } = await openStudio(playground);
  const pane = studio.locator(".react-flow__pane");
  const drop = { x: 240, y: 180 };
  await studio.getByRole("complementary", { name: "Add and apply" }).getByRole("button", { name: "Add contract", exact: true })
    .dragTo(pane, { targetPosition: drop });
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  const placed = await node("Contract Vault1").boundingBox();
  const bounds = await pane.boundingBox();
  assert.ok(Math.abs(placed.x - bounds.x - drop.x) <= 6 && Math.abs(placed.y - bounds.y - drop.y) <= 6,
    `dropped at ${drop.x},${drop.y}; placed at ${placed.x - bounds.x},${placed.y - bounds.y}`);
  assert.deepEqual(errors, []);
});

/** What holds focus inside Studio's shadow root: its label, else its text, else its tag. */
const focused = (studio) => studio.evaluate((host) => {
  const element = host.shadowRoot.activeElement;
  return element ? element.getAttribute("aria-label") || element.textContent || element.tagName : null;
});
const choose = async (select, text) => {
  // Reading options does not wait, so a select that has not rendered would yield none.
  await select.waitFor();
  const labels = await select.locator("option").allInnerTexts();
  await select.selectOption({ index: labels.findIndex((label) => label.includes(text)) });
};

test("assembly keeps the Arkade Script apart from each tapscript leaf", options, async () => {
  const { studio, drawer, addContract, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await studio.getByRole("button", { name: "Spend path spend of SingleSig, operator-enforced" }).click();
  await drawer("Assembly").click();
  const code = studio.locator(".code-content");
  await code.getByText("// Arkade Script (operator-enforced), witness: signature userSig").waitFor();
  await code.getByText("<user> OP_CHECKSIG", { exact: true }).waitFor();
  await code.getByText("<OPERATOR_KEY:spend> OP_CHECKSIG", { exact: true }).waitFor();
  await studio.getByRole("button", { name: "Spend path unilateral of SingleSig, Bitcoin exit" }).click();
  await code.getByText("// No Arkade Script: this path is Bitcoin-enforced only").waitFor();
  await code.getByText("<OPERATOR_EXIT_DELAY> OP_CHECKSEQUENCEVERIFY OP_DROP <user> OP_CHECKSIG", { exact: true }).waitFor();
  assert.deepEqual(errors, []);
});

test("wiring and removal: a path port adds an input, and removing a contract clears what used it", options, async () => {
  const { page, studio, props, toolbar, node, addContract, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark");
  await addContract("htlc.ark");
  await addContract("escrow.ark");
  await node("Contract SingleSig").click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  const step = node("Transaction step spend");
  await studio.getByRole("button", { name: /^Output 0 of spend/ }).click();
  await choose(props.getByLabel("Output 0 recipient"), "Contract · Escrow");
  await studio.getByRole("button", { name: /^Output 0 of spend: Escrow, 10,000 sats, planned/ }).waitFor();

  await settle();
  const from = await node("Contract HTLC").locator('[data-handleid="path:claim"]').boundingBox();
  const to = await step.locator('[data-handleid="in:new"]').boundingBox();
  await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x + to.width / 2, to.y + to.height / 2, { steps: 12 });
  await page.mouse.up();
  assert.deepEqual(await step.locator('[aria-label="Inputs of spend"] .flow-row__name').allInnerTexts(), ["SingleSig · spend", "HTLC · claim"]);

  const remove = async (label) => {
    await node(label).locator(".flow-card__title").click();
    await props.getByRole("button", { name: "Remove contract" }).click();
  };
  await remove("Contract Escrow");
  await studio.getByRole("button", { name: /^Output 0 of spend: No recipient, 10,000 sats, unresolved/ }).waitFor();
  assert.equal(await studio.locator(".flow-edge-label", { hasText: "out 0" }).count(), 0);
  await remove("Contract HTLC");
  assert.deepEqual(await step.locator('[aria-label="Inputs of spend"] .flow-row__name').allInnerTexts(), ["SingleSig · spend"]);
  await remove("Contract SingleSig");
  await step.waitFor({ state: "detached" });
  assert.equal(await studio.locator(".react-flow__node").count(), 0);
  assert.deepEqual(errors, []);
});

test("a graph-authored path takes a wallet input and constructs an Explorer contract", options, async () => {
  const session = await openStudio(playground);
  const { page, studio, props, toolbar, picker, node, drawer, addContract, compiled, run, settle, errors } = session;
  const receiver = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await settle();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await addContract("htlc.ark", { sender: key, receiver, preimageHash: "11".repeat(20), refundTime: "1800000000" });
  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await settle();

  await studio.getByRole("button", { name: /^Output 0 of spend1/ }).click();
  await choose(props.getByLabel("Output 0 recipient"), "Contract · HTLC");
  await props.getByLabel("Output 0 sats").fill("20000");
  await props.getByText("The generated path constructs HTLC for this output, taking sender, receiver, preimageHash, refundTime from the values set on that contract.").waitFor();
  await studio.getByRole("button", { name: /^Output 0 of spend1: HTLC, 20,000 sats, enforced/ }).waitFor();

  // An output of the step is selected; its card's heading selects the step itself.
  await node("Transaction step spend1").locator(".flow-card__title").click();
  await props.getByRole("heading", { name: "spend1", exact: true }).waitFor();
  await choose(props.getByLabel("Input to add"), "Wallet input · Arkade virtual output");
  await props.locator(".pick-commit", { hasText: "Add input" }).click();
  await props.getByText("External to the generated path: it binds this input's amount and assets, not who provides it.").waitFor();
  // Its row did not change the step's size, so its handle is measured on purpose; without that the funding edge is not drawn.
  await studio.locator('.react-flow__edge[data-id="in:step-1:1"]').waitFor({ state: "attached" });
  // Nothing is left to add, so the button's row is gone and focus moved to the input it added.
  assert.equal(await focused(studio), "Arkade virtual output");
  await compiled();
  assert.equal(await studio.locator(".diagnostic-item.error").count(), 0);

  await drawer("Arkade source").click();
  const code = studio.locator(".code-content");
  await code.getByText(`require(tx.outputs[0].script == new HTLC(0x${key}, 0x${receiver}, 0x${"11".repeat(20)}, 1800000000));`).waitFor();
  await code.getByText("// Graph external input: funding-1 (input 1), bound by amount and assets only").waitFor();
  await code.getByText("require(tx.inputs[1].value == 10000);").waitFor();

  await toolbar.getByRole("button", { name: /^Simulate/ }).click();
  assert.match(await run(), /Simulation passed/);
  await props.getByRole("button", { name: "Close simulation" }).click();

  // The generated project is self-contained: it carries the Explorer file it imports and what that file imports.
  await project(session, "Export project…");
  const archive = page.waitForEvent("download");
  await studio.getByRole("dialog", { name: "Export project" }).getByRole("button", { name: "Download archive" }).click();
  const files = unzipSync(new Uint8Array(await readFile(await (await archive).path())));
  for (const name of ["source/Vault1.ark", "source/htlc/htlc.ark", "source/single_sig/single_sig.ark", "imported/htlc/htlc.ark", "imported/single_sig/single_sig.ark"]) {
    assert.ok(files[name], `${name} is missing from ${Object.keys(files).join(", ")}`);
  }
  assert.match(strFromU8(files["source/Vault1.ark"]), /import "\.\/htlc\/htlc\.ark";/);
  assert.deepEqual(errors, []);
});

test("a graph-authored contract opts into a renewal path, and Renewal builds the step that uses it", options, async () => {
  const { page, studio, props, toolbar, picker, node, compiled, run, settle, errors } = await openStudio(playground);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await settle();
  const renewal = studio.locator(".palette").getByRole("button", { name: "Renewal", exact: true });
  await renewal.click();
  const refusal = studio.getByRole("alert").getByText("This contract has no renewal path. Set its Renewal path to “Anyone, near expiry”, then choose Renewal again.");
  await refusal.waitFor();
  await props.getByText("Off: no path of this contract moves its output into a new batch, so it has to be spent or exited before its batch expires.").waitFor();
  await page.waitForFunction(() => document.getElementById("studio-host").shadowRoot.activeElement?.getAttribute("aria-label") === "Renewal path");
  // An error is not taken away by a timer. The next change to the graph clears it.
  await page.waitForTimeout(6_300);
  assert.equal(await refusal.count(), 1);

  await choose(props.getByLabel("Renewal path"), "Anyone, near expiry");
  await refusal.waitFor({ state: "detached" });
  await studio.getByRole("button", { name: "Spend path renew of Vault1, operator-enforced" }).waitFor();
  await compiled();
  await node("Contract Vault1").locator(".flow-card__title").click();
  await renewal.click();
  await settle();
  await props.getByRole("heading", { name: "renew", exact: true }).waitFor();
  await props.getByText("Batch: renewal").waitFor();
  await studio.getByRole("button", { name: /^Output 0 of renew: Vault1 #2, 10,000 sats, enforced/ }).waitFor();

  // Nothing funds the vault, so its expiry is one assumed batch lifetime away and the window is still closed.
  await toolbar.getByRole("button", { name: /^Simulate/ }).click();
  assert.match(await run(), /Simulation failed .*First failing check: require\(checkTime\(this\.expiry - 86400\)\);/);
  await props.getByText("Mock transaction", { exact: true }).first().click();
  await props.getByLabel("Operator clock (Unix seconds)").fill(String(1_800_000_000 + 604_672 - 100));
  assert.match(await run(), /Simulation passed/);
  assert.deepEqual(errors, []);
});

test("a pasted indexer output becomes a read-only funding input, and bad text is refused in place", options, async () => {
  const { studio, props, node, settle, errors } = await openStudio(playground);
  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await settle();
  await props.getByText("Paste an observed output").click();
  const text = props.getByLabel("Snapshot JSON");
  await text.fill("vtxo ab:0");
  await props.getByRole("button", { name: "Read snapshot" }).click();
  await props.getByRole("alert").getByText("That is not JSON. Paste one output as the indexer, the SDK or an Esplora API returns it.").waitFor();
  assert.equal(await props.getByLabel("BTC amount in sats").inputValue(), "10000");
  // Only reading an output makes an input observed: a fixture offers no such choice.
  assert.equal(await props.getByLabel("Origin").count(), 0);

  // Six days left when observed. The scenario's clock starts in 2027, so the output keeps the time it had left.
  const output = (flags = {}) => JSON.stringify({
    outpoint: { txid: "ab".repeat(32), vout: 0 }, createdAt: "1767225600", expiresAt: String(Math.floor(Date.now() / 1000) + 518_400), amount: "50000", script: `5120${"cd".repeat(32)}`,
    isPreconfirmed: true, isSwept: false, isUnrolled: false, isSpent: false, spentBy: "", commitmentTxids: [], settledBy: "", arkTxid: "",
    assets: [{ assetId: `${"cd".repeat(32)}0300`, amount: "7" }], depth: 1, ...flags,
  });
  await text.fill(output());
  await props.getByRole("button", { name: "Read snapshot" }).click();
  await props.getByText(/^Read from the operator's indexer\. Its batch expires \d{4}-\d\d-\d\d \d\d:\d\d UTC, \d+ s after it was observed\. The scenario keeps its own clock, where that is 2027-01-21 0(7:59|8:00) UTC\.$/).waitFor();
  await studio.getByRole("status").filter({ hasText: "Read from the operator's indexer." }).waitFor({ state: "attached" });
  // The button disabled itself once the text was read, so focus went back to the field.
  assert.equal(await focused(studio), "TEXTAREA");
  const funding = node("Funding input Arkade virtual output");
  await funding.getByText("50,000 sats · 7 ASSET1").waitFor();
  await funding.getByText("Arkade virtual output · snapshot").waitFor();
  assert.match(await props.getByLabel("Observed output (outpoint, time observed)").inputValue(), new RegExp(`^${"ab".repeat(32)}:0, observed \\d{4}-.*, expiring \\d{4}-`));
  for (const label of ["BTC amount in sats", "Batch expiry (Unix seconds)", "Observed output (outpoint, time observed)"]) {
    const field = props.getByLabel(label);
    assert.equal(await field.getAttribute("readonly"), "");
    assert.match(await field.evaluate((element) => element.getRootNode().getElementById(element.getAttribute("aria-describedby")).textContent), /^Read-only: its kind and amounts are what was observed/);
  }
  const placed = Number(await props.getByLabel("Batch expiry (Unix seconds)").inputValue());
  assert.ok(placed <= 1_800_518_400 && placed > 1_800_518_400 - 120, String(placed));
  assert.equal(await props.getByLabel("Kind").isDisabled(), true);

  // The same output read again as spent says so, in the header and beside its origin.
  await text.fill(output({ isSpent: true }));
  await props.getByRole("button", { name: "Read snapshot" }).click();
  const state = props.locator(".inline-issue", { hasText: "The source reports this output as spent: nothing can spend it again." });
  await state.waitFor();
  await props.getByText(/observed snapshot, reported as spent\./).waitFor();

  await choose(props.getByLabel("Origin"), "Saved fixture (values you enter)");
  assert.equal(await props.getByLabel("BTC amount in sats").getAttribute("readonly"), null);
  assert.deepEqual([await props.getByLabel("Origin").count(), await state.count()], [0, 0]);
  assert.deepEqual(errors, []);
});

test("a spent snapshot fails the spend it funds, and a Bitcoin snapshot moves the contract it funds onchain", options, async () => {
  const { studio, props, toolbar, node, drawer, addContract, pick, simulate, run, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Add funding/ }).click();
  await settle();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await props.getByRole("button", { name: "New recipient key" }).click();
  await settle();
  const read = async (value) => {
    await pick("Arkade virtual output");
    if (!await props.getByLabel("Snapshot JSON").isVisible()) await props.getByText("Paste an observed output").click();
    await props.getByLabel("Snapshot JSON").fill(JSON.stringify(value));
    await props.getByRole("button", { name: "Read snapshot" }).click();
  };
  const output = { outpoint: { txid: "ab".repeat(32), vout: 0 }, amount: "10000", script: `5120${"cd".repeat(32)}`, expiresAt: String(Math.floor(Date.now() / 1000) + 86_400) };

  await read({ ...output, isSpent: true });
  await props.locator(".inline-issue", { hasText: "The source reports this output as spent" }).waitFor();
  await simulate("spend");
  assert.match(await run(), /Simulation failed .*First failing check: Input 0: spent \(Its snapshot reports this output as already spent, so the operator rejects any spend of it\.\)/);
  await props.getByRole("button", { name: "Close simulation" }).click();
  await drawer("Timeline").click();
  const arkade = studio.getByLabel("Arkade lane");
  await arkade.locator(".timeline-event", { hasText: "Virtual output: Arkade virtual output" }).getByText("Spent already, as its snapshot reports. Nothing can spend it again.").waitFor();
  await arkade.locator(".timeline-event", { hasText: "spend: operator-enforced spend" }).getByText("nothing: its snapshot reports this input as spent").waitFor();

  // Read again as live, the flag is gone and the spend passes.
  await read(output);
  await simulate("spend");
  assert.match(await run(), /Simulation passed/);
  await props.getByRole("button", { name: "Close simulation" }).click();

  // Reading a Bitcoin UTXO keeps the contract funded and moves it onchain, and says so.
  await read({ txid: "ab".repeat(32), vout: 1, value: 100_000, status: { confirmed: true, block_height: 870_000 } });
  await props.getByText("Read from an Esplora API. The mock chain keeps its own heights, so Studio places it at the scenario's tip, height 100. "
    + "What this input funds is now onchain: transactions that spend it confirm on Bitcoin, carry no anchor, pay a miner fee and have no batch expiry.").waitFor();
  await node("Contract SingleSig").getByText("Holds 100,000 sats · funding input · onchain").waitFor();
  await props.getByText(/^A height of the mock chain: Studio placed the observed output at the scenario's tip when it was read\./).waitFor();

  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await settle();
  await props.getByText("Paste an observed output").click();
  await props.getByLabel("Snapshot JSON").fill(JSON.stringify({ txid: "ab".repeat(32), vout: 1, value: 100_000, status: { confirmed: true, block_height: 870_000 } }));
  await props.getByRole("button", { name: "Read snapshot" }).click();
  await props.getByRole("alert").getByText("Bitcoin UTXO already holds this output. One output is one funding input.").waitFor();
  assert.deepEqual(errors, []);
});

test("making a funding input a Bitcoin UTXO moves the contract it funds onchain, and a free one can board", options, async () => {
  const { studio, props, toolbar, node, addContract, pick, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Add funding/ }).click();
  await settle();
  await node("Contract SingleSig").getByText("Holds 10,000 sats · funding input").waitFor();
  await pick("Arkade virtual output");
  await choose(props.getByLabel("Kind"), "Mock Bitcoin UTXO");
  await props.getByText(/^What this input funds is now onchain: transactions that spend it confirm on Bitcoin/).waitFor();
  await studio.getByRole("status").filter({ hasText: "What this input funds is now onchain" }).waitFor({ state: "attached" });
  await node("Contract SingleSig").getByText("Holds 10,000 sats · funding input · onchain").waitFor();
  // It funds a contract, so boarding it as well would spend it twice.
  assert.equal(await toolbar.getByRole("button", { name: /^Add boarding step/ }).count(), 0);

  await node("Contract SingleSig").locator(".flow-card__title").click();
  await choose(props.getByLabel("Funding input"), "None (assumed amount)");
  await node("Contract SingleSig").getByText("Holds 10,000 sats · assumed").waitFor();
  await pick("Bitcoin UTXO");
  await toolbar.getByRole("button", { name: /^Add boarding step/ }).click();
  await settle();
  await pick("Bitcoin UTXO");
  await toolbar.getByRole("button", { name: /^Open boarding step/ }).click();
  await props.getByRole("heading", { name: "boarding", exact: true }).waitFor();
  assert.equal(await studio.locator(".outline-item").filter({ hasText: /^boarding$/ }).count(), 1);
  assert.equal(await studio.locator(".unsaved-status").count(), 0);
  assert.deepEqual(errors, []);
});

test("a Bitcoin UTXO wired by hand: a step that spends a virtual output refuses it, and the contract it reaches goes onchain", options, async () => {
  const { page, studio, props, toolbar, node, addContract, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await choose(props.getByLabel("Kind"), "Mock Bitcoin UTXO");
  const step = node("Transaction step spend");
  const wire = async (target, at) => {
    await settle();
    const from = await node("Funding input Bitcoin UTXO").locator('[data-handleid="out"]').boundingBox();
    const to = await target.boundingBox();
    await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
    await page.mouse.down();
    await page.mouse.move(to.x + at(to).x, to.y + at(to).y, { steps: 12 });
    await page.mouse.up();
  };

  await wire(step.locator('[data-handleid="in:new"]'), ({ width, height }) => ({ x: width / 2, y: height / 2 }));
  await studio.getByRole("alert").getByText("Bitcoin UTXO cannot be an input of spend. It is an onchain output, and input 0 of this step is a virtual output. "
    + "One Arkade transaction spends one kind: board it in a batch first, or spend it in a transaction of its own.").waitFor();
  assert.deepEqual(await step.locator('[aria-label="Inputs of spend"] .flow-row__name').allInnerTexts(), ["SingleSig · spend"]);

  await wire(node("Contract SingleSig"), () => ({ x: 30, y: 30 }));
  await node("Contract SingleSig").getByText("Holds 10,000 sats · funding input · onchain").waitFor();
  await step.getByText("Arkade transaction, onchain · 1 in / 1 out · 10,000 sats").waitFor();
  assert.deepEqual(errors, []);
});

test("a contract's onchain output boards through its operator-enforced path", options, async () => {
  const { studio, props, node, addContract, simulate, run, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await props.getByRole("button", { name: "Fund from a new Bitcoin UTXO" }).click();
  await node("Contract SingleSig").getByText("Holds 10,000 sats · funding input · onchain").waitFor();
  await studio.locator(".palette").getByRole("button", { name: "Boarding", exact: true }).click();
  await node("Transaction step spend").getByText("Batch: boarding · 1 in / 1 out · 10,000 sats").waitFor();
  await simulate("spend");
  assert.match(await run(), /Simulation passed/);
  assert.equal(await studio.locator(".diagnostic-item.error").count(), 0);
  assert.deepEqual(errors, []);
});

test("drag: a path a step defines is refused by a batch step, and an exit step offers wallet inputs of both kinds", options, async () => {
  const { page, studio, props, toolbar, picker, node, addContract, pick, settle, errors } = await openStudio(playground);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await settle();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await addContract("single_sig.ark", { user: key });
  await studio.locator(".palette").getByRole("button", { name: "Renewal", exact: true }).click();
  const batch = node("Transaction step spend");
  await batch.getByText("Batch: renewal · 1 in / 1 out · 10,000 sats").waitFor();
  await studio.getByRole("button", { name: "Fit graph" }).click();
  await settle();
  const from = await node("Contract Vault1").locator('[data-handleid="path:spend1"]').boundingBox();
  const to = await batch.locator('[data-handleid="in:new"]').boundingBox();
  await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x + to.width / 2, to.y + to.height / 2, { steps: 12 });
  await page.mouse.up();
  await studio.locator(".notice", { hasText: "Only an Arkade transaction step defines a path. A batch uses the contract's renewal path, and an exit its exit path." }).waitFor();
  assert.deepEqual(await batch.locator('[aria-label="Inputs of spend"] .flow-row__name').allInnerTexts(), ["SingleSig #1 · spend"]);

  for (const kind of ["Existing Arkade virtual output", "Mock Bitcoin UTXO"]) {
    await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
    await choose(props.getByLabel("Kind"), kind);
  }
  await node("Contract SingleSig #1").locator(".flow-card__title").click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^unilateral/ }).click();
  await pick("unilateral");
  const offered = await props.getByLabel("Input to add").locator("option").allInnerTexts();
  assert.deepEqual(offered.filter((label) => label.startsWith("Wallet input")), ["Wallet input · Arkade virtual output", "Wallet input · Bitcoin UTXO"]);
  assert.deepEqual(errors, []);
});

/** Drags a port's wire to the middle of `target`, or with none to a point of the canvas that holds nothing. */
const wire = async ({ page, studio, settle }, port, target) => {
  await settle();
  const from = await port.boundingBox();
  const box = await (target ?? studio.locator(".react-flow__pane")).boundingBox();
  const to = target ? { x: box.x + box.width / 2, y: box.y + box.height / 2 } : await page.evaluate(({ x, y, width, height }) => {
    const root = document.getElementById("studio-host").shadowRoot;
    const spots = [[0.5, 0.82], [0.82, 0.18], [0.18, 0.18], [0.18, 0.82], [0.82, 0.82], [0.5, 0.12]].map(([across, down]) => ({ x: x + width * across, y: y + height * down }));
    return spots.find((spot) => root.elementFromPoint(spot.x, spot.y)?.classList.contains("react-flow__pane"));
  }, box);
  await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x, to.y, { steps: 12 });
  await page.mouse.up();
};

test("drag: a path wire dropped on the canvas offers the steps it can start, and a step refuses a wire it cannot spend", options, async () => {
  const session = await openStudio(playground);
  const { studio, props, node, addContract, errors } = session;
  await addContract("single_sig.ark", { user: key });
  const spend = node("Contract SingleSig").locator('[data-handleid="path:spend"]');
  const step = (kind) => studio.locator('[data-node-kind="step"]', { hasText: kind });
  const menu = studio.getByRole("menu", { name: "Spend SingleSig through spend in" });

  await wire(session, spend);
  await menu.waitFor();
  assert.deepEqual((await menu.getByRole("menuitem").allInnerTexts()).map((text) => text.split("\n")[0]), ["Arkade transaction", "Batch: renewal", "Batch: collaborative exit"]);
  await menu.getByRole("menuitem", { name: /^Batch: collaborative exit/ }).click();
  await step("Batch: collaborative exit · 1 in / 1 out · 10,000 sats").waitFor();
  await props.getByText("Needs a forfeit, the transaction that gives this output to the operator once the commitment transaction confirms.", { exact: false }).waitFor();

  // The first item is what the wire did before it offered a choice.
  await wire(session, spend);
  await menu.getByRole("menuitem", { name: /^Arkade transaction/ }).click();
  await step("Arkade transaction · 1 in / 1 out · 10,000 sats").waitFor();

  // Another contract joins the batch by its wire, and the batch refuses the wire it already has.
  await addContract("htlc.ark");
  await wire(session, node("Contract HTLC").locator('[data-handleid="path:claim"]'), step("Batch: collaborative exit").locator('[data-handleid="in:new"]'));
  await step("Batch: collaborative exit · 2 in / 1 out · 20,000 sats").waitFor();
  await wire(session, spend, step("Batch: collaborative exit").locator('[data-handleid="in:new"]'));
  await studio.locator(".notice", { hasText: "That output is already an input of this transaction. One output is spent once." }).waitFor();

  // An onchain output is refused by an offchain step before it is added, with the reason.
  await addContract("escrow.ark");
  await props.getByRole("button", { name: "Fund from a new Bitcoin UTXO" }).click();
  await node("Contract Escrow").getByText("funding input · onchain", { exact: false }).waitFor();
  await wire(session, node("Contract Escrow").locator('[data-handleid^="path:"]').first(), step("Arkade transaction · 1 in / 1 out").locator('[data-handleid="in:new"]'));
  await studio.locator(".notice", { hasText: /^Escrow cannot be an input of spend #\d\. It is an onchain output, and input 0 of this step is a virtual output\./ }).waitFor();
  await step("Arkade transaction · 1 in / 1 out · 10,000 sats").waitFor();

  // Onchain, the same wire offers boarding in place of renewal and exit. A virtual output's wire also renews.
  await wire(session, node("Contract Escrow").locator('[data-handleid^="path:"]').first());
  const onchain = studio.getByRole("menu", { name: /^Spend Escrow through/ });
  await onchain.waitFor();
  assert.deepEqual((await onchain.getByRole("menuitem").allInnerTexts()).map((text) => text.split("\n")[0]), ["Arkade transaction", "Batch: boarding"]);
  await onchain.getByRole("menuitem", { name: /^Batch: boarding/ }).click();
  await step(/Batch: boarding · 1 in \/ \d out · 10,000 sats/).waitFor();
  await wire(session, spend);
  await menu.getByRole("menuitem", { name: /^Batch: renewal/ }).click();
  await step("Batch: renewal · 1 in / 1 out · 10,000 sats").waitFor();
  assert.deepEqual(errors, []);
});

test("drag: a wallet's output boards or exits from its own wire, and a step that carries no packet lists no extension", options, async () => {
  const session = await openStudio(playground);
  const { studio, props, toolbar, node, addContract, pick, errors } = session;
  const add = () => studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  const step = (kind) => studio.locator('[data-node-kind="step"]', { hasText: kind });
  const fund = studio.getByRole("menu", { name: "Fund" });

  await studio.locator(".canvas-empty").waitFor();
  await add();
  await toolbar.getByRole("button", { name: /^Collaborative exit/ }).waitFor();
  // The empty state would lie over the one item on the canvas and take its clicks.
  assert.equal(await studio.locator(".canvas-empty").count(), 0);
  await wire(session, node("Funding input Arkade virtual output").locator('[data-handleid="out"]'));
  await fund.waitFor();
  assert.deepEqual((await fund.getByRole("menuitem").allInnerTexts()).map((text) => text.split("\n")[0]), ["Contract from the Explorer…", "Batch: collaborative exit"]);
  await fund.getByRole("menuitem", { name: /^Batch: collaborative exit/ }).click();
  await node("Transaction step offboard").getByText("Batch: collaborative exit · 1 in / 1 out · 10,000 sats").waitFor();
  await props.getByText("It is signed by its wallet.", { exact: false }).waitFor();

  await add();
  await choose(props.getByLabel("Kind"), "Mock Bitcoin UTXO");
  await wire(session, node("Funding input Bitcoin UTXO").locator('[data-handleid="out"]'));
  await fund.getByRole("menuitem", { name: /^Batch: boarding/ }).click();
  await node("Transaction step boarding").getByText("Batch: boarding · 1 in / 1 out · 10,000 sats").waitFor();

  // The same exit from the toolbar, for a wallet output that nothing uses yet.
  await add();
  await toolbar.getByRole("button", { name: /^Collaborative exit/ }).click();
  await step("Batch: collaborative exit").nth(1).waitFor();

  // An Arkade transaction left with a wallet input alone carries no packet: no extension row, and the anchor moves up.
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await add();
  await pick("spend");
  const paid = node("Transaction step spend");
  await paid.getByText("extension · packets").waitFor();
  await choose(props.getByLabel("Input to add"), "Wallet input · Arkade virtual output");
  await props.locator(".pick-commit", { hasText: "Add input" }).click();
  await props.getByRole("button", { name: "Remove input 0" }).click();
  await paid.getByText("anchor · P2A").waitFor();
  assert.equal(await paid.getByText("extension · packets").count(), 0);
  await props.getByText("This transaction carries no packet, so it has no extension output: output 1 is the P2A anchor.").waitFor();
  assert.deepEqual(errors, []);
});

test("drag: wallet outputs join a batch by their wires, a virtual one to renew and a Bitcoin UTXO to board", options, async () => {
  const session = await openStudio(playground);
  const { studio, props, node, addContract, errors } = session;
  await addContract("single_sig.ark", { user: key });
  await studio.locator(".palette").getByRole("button", { name: "Renewal", exact: true }).click();
  const batch = node("Transaction step spend");
  await batch.getByText("Batch: renewal · 1 in / 1 out · 10,000 sats").waitFor();
  const join = async (label) => wire(session, node(`Funding input ${label}`).locator('[data-handleid="out"]'), batch.locator('[data-handleid="in:new"]'));

  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await join("Arkade virtual output");
  await batch.getByText("Batch: renewal · 2 in / 1 out · 20,000 sats").waitFor();
  await studio.locator(".palette").getByRole("button", { name: "Add funding input" }).click();
  await choose(props.getByLabel("Kind"), "Mock Bitcoin UTXO");
  await join("Bitcoin UTXO");
  await batch.getByText("Batch: boarding, renewal · 3 in / 1 out · 30,000 sats").waitFor();
  assert.deepEqual(await batch.locator('[aria-label="Inputs of spend"] .flow-row__name').allInnerTexts(), ["SingleSig #1 · spend", "Arkade virtual output · wallet input", "Bitcoin UTXO · wallet input"]);
  assert.equal(await studio.locator(".diagnostic-item.error").count(), 0);
  assert.deepEqual(errors, []);
});

test("a draft an earlier build saved with a boarding step opens as a batch", options, async () => {
  const saved = await readFile(new URL("./fixtures/saved/bitcoin-exit.json", import.meta.url), "utf8");
  assert.match(saved, /"scope": ?"boarding"/);
  const { studio, node, errors } = await openStudio(playground, { init: `localStorage.setItem("arkade-studio-v2", JSON.stringify({ doc: ${saved}, selection: null }));` });
  await node("Transaction step boarding").getByText(/^Batch: boarding · 1 in \/ 1 out/).waitFor();
  assert.equal(await studio.getByText("The saved draft could not be read.", { exact: false }).count(), 0);
  assert.deepEqual(errors, []);
});

test("a path defined by an onchain step runs onchain only, with the miner fee its amounts fix", options, async () => {
  const { studio, props, picker, toolbar, node, pick, simulate, run, errors } = await openStudio(playground);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await props.getByRole("button", { name: "Fund from a new Bitcoin UTXO" }).click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await props.getByRole("button", { name: "New recipient key" }).click();
  await props.getByLabel("Output 0 sats").fill("9500");
  await pick("Recipient 1");
  await props.getByLabel("Taproot output key (32 bytes, hex)").fill(key);
  await studio.locator(".compiler-status.ready", { hasText: /^Compiled$/ }).waitFor();
  await node("Transaction step spend1").getByText("Arkade transaction, onchain · 1 in / 1 out · 10,000 sats").waitFor();
  await pick("spend1");
  await props.getByText("The path runs onchain only. It pins every amount and the output count, so its miner fee is fixed at 500 sats.", { exact: false }).waitFor();
  await simulate("spend1");
  assert.match(await run(), /Simulation passed/);
  await props.getByText("10000 in, 9500 out, fee 500.").waitFor();
  assert.deepEqual(errors, []);
});

test("a contract has one source of funds, and a step that fails a plan check does not run in the scenario", options, async () => {
  const { studio, props, toolbar, node, drawer, addContract, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Add funding/ }).click();
  await settle();
  await addContract("single_sig.ark");
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await choose(props.getByLabel("Output 0 recipient"), "Contract · SingleSig #1");
  await studio.locator(".notice", { hasText: "SingleSig #1 is now created by a transaction, so its funding input no longer funds it." }).waitFor();
  await node("Contract SingleSig #1").getByText("Holds 10,000 sats · from a transaction").waitFor();

  await props.getByLabel("Output 0 sats").fill("20000");
  await drawer("Timeline").click();
  const spend = studio.getByLabel("Arkade lane").locator(".timeline-event", { hasText: "spend: operator-enforced spend" });
  await spend.getByRole("button", { name: "Run in scenario" }).click();
  await studio.getByRole("alert").getByText("spend: operator-enforced spend did not run. It fails a check that needs no witness: Sats: insufficient funding (Outputs need 20000 sats but the inputs carry 10000.)").waitFor();
  assert.equal(await spend.getAttribute("data-status"), "ready");
  await props.getByLabel("Output 0 sats").fill("10000");
  await spend.getByRole("button", { name: "Run in scenario" }).click();
  await spend.getByText(/^Ran at height 100, /).waitFor();

  await addContract("htlc.ark");
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^claim/ }).click();
  const claim = studio.getByLabel("Arkade lane").locator(".timeline-event", { hasText: "claim: operator-enforced spend" });
  await claim.getByRole("button", { name: "Run in scenario" }).click();
  await claim.getByText(/^Ran at height 100, /).waitFor();
  assert.deepEqual(errors, []);
});

test("resetting a simulation drops an unfinished packet entry, also when the packet itself did not change", options, async () => {
  const { page, studio, props, toolbar, node, addContract, settle, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await props.getByRole("button", { name: "Add application packet" }).click();
  await toolbar.getByRole("button", { name: /^Simulate/ }).click();
  await props.getByText("Mock transaction", { exact: true }).first().click();
  await props.getByLabel("Output 0 mock sats").fill("9000");
  const bytes = props.getByLabel("Packet 2 bytes (hex)");
  await bytes.pressSequentially("a");
  assert.equal(await bytes.getAttribute("aria-invalid"), "true");
  const before = await node("Transaction step spend").boundingBox();
  await node("Transaction step spend").focus();
  await page.keyboard.press("ArrowRight");
  await settle();
  assert.notEqual((await node("Transaction step spend").boundingBox()).x, before.x);
  assert.deepEqual([await props.getByLabel("Output 0 mock sats").inputValue(), await bytes.inputValue()], ["9000", "a"]);
  await props.getByRole("button", { name: "Reset to plan" }).click();
  await props.locator('[aria-invalid="true"]').waitFor({ state: "detached" });
  assert.equal(await bytes.inputValue(), "");
  assert.deepEqual(errors, []);
});

test("a graph-authored step whose recipient has no key yet is a step to finish, and its simulation says why", options, async () => {
  const { studio, props, picker, toolbar, simulate, run, errors } = await openStudio(playground);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  // Until the output has somewhere to go, choosing that leads and simulating follows.
  assert.deepEqual((await toolbar.getByRole("button").evaluateAll((all) => all.map((button) => button.firstChild.textContent))).slice(0, 2), ["Choose recipient", "Simulate"]);
  await props.getByRole("button", { name: "New recipient key" }).click();
  await studio.locator(".compiler-status.ready", { hasText: "Compiled · steps to finish" }).waitFor();
  await studio.getByRole("tab", { name: /^Problems/ }).click();
  await studio.locator(".diagnostic-item", { hasText: "spend1: output 0 pays Recipient 1, whose key is not set. Enter the key to generate this path." }).waitFor();
  await simulate("spend1");
  assert.match(await run(), /Simulation failed .*This step defines the path, and the path is not generated yet\. spend1: output 0 pays Recipient 1, whose key is not set\./);
  await props.getByRole("button", { name: "Close simulation" }).click();

  await studio.locator(".outline-item").filter({ hasText: /^Recipient 1$/ }).click();
  await props.getByLabel("Taproot output key (32 bytes, hex)").fill(key);
  await studio.locator(".compiler-status.ready", { hasText: /^Compiled$/ }).waitFor();
  await simulate("spend1");
  assert.match(await run(), /Simulation passed/);
  assert.deepEqual(errors, []);
});

test("focus and messages stay with the user: reissue, timeline actions, scenario settings and unsaved fields", options, async () => {
  const { page, studio, props, example, pick, drawer, errors } = await openStudio(playground);
  const holds = (test) => page.waitForFunction(test, undefined, { timeout: 5_000 });
  await example("Mint authority");
  await pick("mint");
  // Only an asset with a control asset can be reissued. Focus lands on the units the button added, then on what remains when they go.
  assert.deepEqual(await props.getByLabel("Asset to reissue").locator("option").allInnerTexts(), ["Reissue an existing asset…", "POINTS"]);
  await choose(props.getByLabel("Asset to reissue"), "POINTS");
  await props.getByRole("button", { name: "Reissue", exact: true }).click();
  await holds(() => document.getElementById("studio-host").shadowRoot.activeElement?.closest("[data-op]")?.getAttribute("data-op") === "points:reissue");
  await props.getByRole("button", { name: "Remove reissue of POINTS" }).click();
  await holds(() => document.getElementById("studio-host").shadowRoot.activeElement?.textContent === "Issue new asset");

  // A value a graph file cannot store is not saved over the last valid draft.
  const sats = props.getByLabel("Output 0 sats");
  const amount = await sats.inputValue();
  const stored = () => page.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].outputs[0].sats);
  await sats.fill("");
  await studio.locator(".unsaved-status").getByText("Draft not saved. A field holds a value a graph file cannot store (steps.0.outputs.0.sats). The last valid draft stays saved.").waitFor();
  assert.equal(await stored(), amount);
  await sats.fill(amount);
  await studio.locator(".unsaved-status").waitFor({ state: "hidden" });

  await props.getByRole("button", { name: "Add application packet" }).click();
  await props.getByLabel("Packet 0 type").fill("1");
  await props.getByText("Enter a type from 2 to 255.").waitFor();
  // A type another packet has is refused too, and the entry goes when that other packet's type changes, since it never took effect.
  await props.getByRole("button", { name: "Add application packet" }).click();
  await props.getByLabel("Packet 0 type").fill("3");
  await props.getByText("Another packet of this step has that type.").waitFor();
  await props.getByLabel("Packet 1 type").fill("4");
  assert.equal(await props.getByLabel("Packet 0 type").inputValue(), "2");
  await props.getByRole("button", { name: "Remove packet 4" }).click();
  const bytes = props.getByLabel("Packet 2 bytes");
  await bytes.pressSequentially("a");
  assert.deepEqual([await bytes.inputValue(), await bytes.getAttribute("aria-invalid")], ["a", "true"]);
  await props.getByText("Enter whole bytes: an even number of hex digits.").waitFor();
  await bytes.pressSequentially("b");
  assert.deepEqual([await bytes.inputValue(), await bytes.getAttribute("aria-invalid")], ["ab", null]);
  await props.getByText("1 byte(s). A script reads at most 520.").waitFor();
  await props.getByRole("button", { name: "Remove packet 2" }).click();

  // The reissue above left its unit in an output, so the step no longer balances and would not run. Start again from the example.
  await example("Mint authority");
  await drawer("Timeline").click();
  const mint = studio.getByLabel("Arkade lane").locator(".timeline-event", { hasText: "mint: operator-enforced spend" });
  await mint.getByRole("button", { name: "Run in scenario" }).click();
  await holds(() => document.getElementById("studio-host").shadowRoot.activeElement?.textContent === "mint: operator-enforced spend");
  // A setting below its floor stays in the field with the reason, and the last valid value stays in use.
  const lifetime = studio.getByLabel("Batch lifetime in seconds (operator setting)");
  await lifetime.fill("5");
  assert.equal(await lifetime.getAttribute("aria-invalid"), "true");
  await studio.getByText("Enter 512 or more. 604672 stays in use.").waitFor();
  await lifetime.fill("700000");
  assert.equal(await lifetime.getAttribute("aria-invalid"), null);
  assert.deepEqual(errors, []);
});

test("an AssetId field follows a plan asset, and a cycle through its issuing step is reported", options, async () => {
  const { page, studio, props, picker, node, example, compiled, settle, errors } = await openStudio(playground);
  await example("Asset lifecycle");
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  const files = await picker.getByLabel("Explorer contract").locator("option").evaluateAll((all) => all.map(({ value }) => value));
  await picker.getByLabel("Explorer contract").selectOption(files.find((file) => file.endsWith("non_interactive_swap.ark")));
  await choose(picker.getByLabel("offerAssetId follows a plan asset"), "TOKEN");
  await choose(picker.getByLabel("wantAssetId follows a plan asset"), "CTRL");
  // The field shows what it follows, not the reference Studio stores for it.
  await picker.getByText("offerAssetId takes the asset ID of TOKEN from the plan.").waitFor();
  assert.equal(await picker.getByLabel("offerAssetId", { exact: true }).count(), 0);
  await picker.getByLabel("makerPk", { exact: true }).fill(key);
  await picker.getByRole("button", { name: "Place contract" }).click();
  await settle();
  await node("Contract NonInteractiveSwap").getByText("3 of 6 values set · 3 pending").waitFor();
  assert.deepEqual(await page.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.cards.at(-1).bindings.offerAssetId), { $asset: "token" });
  await compiled();
  assert.equal(await studio.locator(".diagnostic-item.error").count(), 0);

  // The whole lifecycle fits only at a small zoom, where the outline is the dependable way to select.
  await studio.locator(".outline-item").filter({ hasText: /^issue$/ }).click();
  await choose(props.getByLabel("Output 0 recipient"), "Contract · NonInteractiveSwap (values pending)");
  await studio.getByRole("tab", { name: /^Problems/ }).click();
  await studio.locator(".diagnostic-item", { hasText: "offerAssetId: TOKEN is issued by issue, whose transaction ID depends on this contract's own script. Bind it in a contract created later." }).waitFor();
  await node("Contract NonInteractiveSwap").locator('[aria-label="Has errors"]').waitFor();
  assert.deepEqual(errors, []);
});

test("an unbalanced graph-authored step is flagged on the step and in Problems, then recovers", options, async () => {
  const { studio, props, picker, toolbar, node, drawer, compiled, status, errors } = await openStudio(playground);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await props.getByRole("button", { name: "New contract", exact: true }).click();
  await compiled();
  await props.getByLabel("Output 0 sats").fill("9000");
  await studio.locator(".compiler-status.invalid").waitFor();
  assert.match(await status.innerText(), /Graph has errors/);
  assert.equal(await props.getByLabel("Satoshi balance").getAttribute("data-status"), "invalid");
  await node("Transaction step spend1").locator('[aria-label="Has errors"]').waitFor();
  await studio.getByRole("tab", { name: /^Problems/ }).click();
  await studio.locator(".diagnostic-item", { hasText: "Satoshis must balance" }).waitFor();
  await drawer("Timeline").click();
  await props.getByLabel("Output 0 sats").fill("10000");
  await compiled();
  assert.equal(await props.getByLabel("Satoshi balance").getAttribute("data-status"), "balanced");
  assert.deepEqual(errors, []);
});

test("turning a hashlock off leaves a path that compiles, and an emptied timelock keeps its time", options, async () => {
  const { page, studio, props, picker, toolbar, compiled, errors } = await openStudio(playground);
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await props.getByRole("button", { name: "New contract", exact: true }).click();
  await compiled();
  await props.getByText("Authorization and guards").click();
  await props.getByLabel("Input 0 hashlock").selectOption("sha256");
  await props.getByLabel("Input 0 witness 2 name").waitFor();
  await props.getByLabel("Input 0 hashlock").selectOption("none");
  await props.getByLabel("Input 0 witness 2 name").waitFor({ state: "detached" });
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.definitions[0].state.length === 1);

  await props.getByLabel("Timelock").selectOption("absolute");
  const time = props.getByLabel("Earliest operator time (Unix seconds)");
  const set = Number(await time.inputValue());
  await page.waitForFunction((value) => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].notBefore === value, set);
  await time.fill("");
  assert.equal(await time.getAttribute("aria-invalid"), "true");
  await time.fill(String(set + 60));
  await page.waitForFunction((value) => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].notBefore === value, set + 60);
  assert.deepEqual((await saved()).steps[0].inputs[0].guard.witness.map(({ name }) => name), ["ownerSig"]);
  await studio.locator(".compiler-status.ready", { hasText: /^Compiled$/ }).waitFor();
  assert.deepEqual(errors, []);
});

test("removing an output makes the issue form ask for its output again", options, async () => {
  const { page, studio, props, toolbar, addContract, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  for (let added = 0; added < 2; added += 1) await props.getByRole("button", { name: "Add output", exact: true }).click();
  await props.getByRole("button", { name: "Issue new asset" }).click();
  const output = props.getByLabel("Receiving output");
  await output.selectOption("1");
  await props.getByRole("button", { name: "Remove output 0" }).click();
  await props.locator('button[type="submit"]:disabled', { hasText: "Issue" }).waitFor();
  assert.equal(await output.inputValue(), "");
  // An added output moves none, so the pick stays.
  await output.selectOption("1");
  await props.getByRole("button", { name: "Add output", exact: true }).click();
  assert.equal(await output.inputValue(), "1");
  await props.getByRole("button", { name: "Issue", exact: true }).click();
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].outputs.map(({ assets }) => assets.length).join() === "0,1,0");
  assert.deepEqual(errors, []);
});

test("a packet binding claims only the rules of its type, and reading another output drops the fixture's packets", options, async () => {
  const { page, props, example, pick, errors } = await openStudio(playground);
  await example("Packet counter");
  await pick("increment #1");
  await props.getByText("Input 0: reads packet state").waitFor();
  await props.getByRole("button", { name: "Add application packet" }).click();
  await props.getByLabel("State packet").selectOption("3");
  await props.getByText("Input 0: reads a packet, not known to be packet 3").waitFor();
  assert.equal(await props.getByText("Input 0: reads packet state").count(), 0);

  await pick("Counter at 1");
  await props.getByText("Paste an observed output").click();
  await props.getByLabel("Snapshot JSON").fill(JSON.stringify({ outpoint: { txid: "ab".repeat(32), vout: 0 }, amount: "20000", script: `5120${"cd".repeat(32)}` }));
  await props.getByRole("button", { name: "Read snapshot" }).click();
  await props.getByText("The packets this input carried were removed: they described the transaction that made another output.", { exact: false }).first().waitFor();
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.funding[0].packets.length === 0);
  assert.deepEqual(errors, []);
});

test("an output's panel sends it to a contract from the Explorer, and the guide does not start over when a chain ends at a key", options, async () => {
  const { page, studio, props, toolbar, picker, addContract, errors } = await openStudio(playground, { guide: true });
  const guide = studio.getByRole("region", { name: "First chain guide" });
  const openPicker = () => props.getByRole("button", { name: "Contract from the Explorer…" }).click();
  const placeSingleSig = async () => {
    const files = await picker.getByLabel("Explorer contract").locator("option").evaluateAll((all) => all.map(({ value }) => value));
    await picker.getByLabel("Explorer contract").selectOption(files.find((file) => file.endsWith("single_sig.ark")));
    await picker.getByRole("button", { name: "Place contract" }).click();
    await picker.waitFor({ state: "hidden" });
  };
  await addContract("single_sig.ark", { user: key });
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  await props.getByText("To pay a public key, send the output to a contract that takes it, such as SingleSig.", { exact: false }).waitFor();
  await props.getByRole("button", { name: "New recipient key" }).click();
  await guide.getByText("step 4 of 4").waitFor();
  await guide.getByRole("button", { name: "Simulate spend", exact: true }).waitFor();

  await openPicker();
  await placeSingleSig();
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].outputs[0].target.kind === "card");
  await guide.getByRole("heading", { name: "Spend the new output" }).waitFor();

  // A route names its output by position, so the picker closes once its step gains or loses an output: no other output takes the contract.
  await studio.getByRole("button", { name: /^Output 0 of spend/ }).click();
  for (const _ of [1, 2]) await props.getByRole("button", { name: "Add output" }).click();
  await studio.getByRole("button", { name: /^Output 1 of spend/ }).click();
  await openPicker();
  await picker.waitFor();
  await props.locator("#output-0 > summary").click();
  await props.getByRole("button", { name: "Remove output 0" }).click();
  await picker.waitFor({ state: "hidden" });
  await studio.locator(".notice", { hasText: "The step's outputs changed, so the contract picker closed. Choose the output again." }).waitFor();
  await props.getByRole("button", { name: "Add output" }).click();
  await page.waitForFunction(() => { const { doc } = JSON.parse(localStorage.getItem("arkade-studio-v2")); return doc.cards.length === 2 && doc.steps[0].outputs.length === 3 && doc.steps[0].outputs.every(({ target }) => !target); });

  await studio.getByRole("button", { name: /^Output 0 of spend/ }).click();
  await openPicker();
  await picker.waitFor();
  await props.getByRole("button", { name: "Remove step" }).click();
  await picker.waitFor({ state: "hidden" });
  await studio.locator(".notice", { hasText: "Its step was removed, so the contract picker closed." }).waitFor();
  await page.waitForFunction(() => { const { doc } = JSON.parse(localStorage.getItem("arkade-studio-v2")); return doc.steps.length === 0 && doc.cards.length === 2; });
  assert.deepEqual(errors, []);
});

test("an output's recipient list offers the spent contract as a new output, which keeps that contract's label", options, async () => {
  const { studio, props, toolbar, node, addContract, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await props.getByLabel("Instance label (optional)").fill("Alice");
  await props.getByRole("button", { name: "Save values" }).click();
  await node("Contract Alice").waitFor();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^spend/ }).click();
  const recipient = props.getByLabel("Output 0 recipient");
  assert.deepEqual(await recipient.locator("option").allInnerTexts(), ["No recipient", "Same contract as Alice (a new output)"]);
  await recipient.selectOption({ label: "Same contract as Alice (a new output)" });
  await node("Contract Alice #2").waitFor();
  await node("Contract Alice #1").waitFor();
  assert.equal(await recipient.evaluate((select) => select.selectedOptions[0].text), "Contract · Alice #2");
  assert.deepEqual(errors, []);
});

test("sending an output to a contract from the Explorer drops the arguments spelled out for its last target", options, async () => {
  const { page, studio, props, toolbar, picker, errors } = await openStudio(playground);
  const output = () => page.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].outputs[0]);
  await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
  await picker.getByRole("button", { name: "New graph-authored contract" }).click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  await studio.getByRole("menuitem", { name: /^Define new path/ }).click();
  await props.getByRole("button", { name: "New contract", exact: true }).click();
  await props.getByLabel("Output 0 owner source").selectOption("literal");
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.steps[0].outputs[0].arguments?.length === 1);
  await props.getByRole("button", { name: "Contract from the Explorer…" }).click();
  const files = await picker.getByLabel("Explorer contract").locator("option").evaluateAll((all) => all.map(({ value }) => value));
  await picker.getByLabel("Explorer contract").selectOption(files.find((file) => file.endsWith("single_sig.ark")));
  await picker.getByRole("button", { name: "Place contract" }).click();
  await picker.waitFor({ state: "hidden" });
  await page.waitForFunction(() => JSON.parse(localStorage.getItem("arkade-studio-v2")).doc.cards.length === 3);
  assert.deepEqual(Object.keys(await output()).sort(), ["assets", "sats", "target"]);
  assert.deepEqual(errors, []);
});

test("opening a graph file: a slow, older read never replaces a newer one", options, async () => {
  const session = await openStudio(playground);
  const { page, studio, node, example, errors } = session;
  await example("Escrow + OrderBook");
  const saving = page.waitForEvent("download");
  await project(session, "Save graph file");
  const fresh = JSON.parse(await readFile(await (await saving).path(), "utf8"));
  const outdated = structuredClone(fresh);
  outdated.steps[0].name = "outdated";
  fresh.steps[0].name = "newer";
  await page.evaluate(() => {
    const text = File.prototype.text;
    File.prototype.text = function () {
      if (this.name !== "slow.json") return text.call(this);
      return new Promise((resolve) => { window.finishOldRead = () => text.call(this).then(resolve); });
    };
  });
  page.on("dialog", (prompt) => prompt.accept());
  const input = studio.locator('input[accept=".json,application/json"]');
  await input.setInputFiles({ name: "slow.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(outdated)) });
  await page.waitForFunction(() => window.finishOldRead);
  await input.setInputFiles({ name: "studio.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(fresh)) });
  await node("Transaction step newer").waitFor();
  await page.evaluate(async () => { await window.finishOldRead(); await new Promise(requestAnimationFrame); });
  await node("Transaction step newer").waitFor();
  assert.equal(await node("Transaction step outdated").count(), 0);

  const graph = JSON.parse(await readFile(new URL("../../../packages/compiler-ir/examples/escrow-orderbook.json", import.meta.url), "utf8"));
  graph.transitions[0].name = "legacy";
  await input.setInputFiles({ name: "graph.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(graph)) });
  await node("Transaction step legacy").waitFor();

  graph.transitions[0].id = graph.actors[0].id;
  await input.setInputFiles({ name: "clash.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(graph)) });
  await studio.getByRole("alert").getByText(`Could not open that file. Two items share the ID "${graph.actors[0].id}".`).waitFor();
  await node("Transaction step legacy").waitFor();
  assert.deepEqual(errors, []);
});

test("imported .ark files land in the Explorer and can be placed", options, async () => {
  const { page, studio, node, tab, addContract, editor, errors } = await openStudio(playground);
  const source = "contract Mine(pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";
  await studio.locator('input[aria-label="Arkade files"]').setInputFiles({ name: "mine.ark", mimeType: "text/plain", buffer: Buffer.from(source) });
  await page.locator("#current-file", { hasText: "/mine.ark" }).waitFor();
  assert.equal(await tab("Source editor").getAttribute("aria-selected"), "true");
  assert.equal((await editor()).text, source);
  await tab("Studio").click();
  await addContract("/mine.ark");
  await node("Contract Mine").getByText("/mine.ark").waitFor();
  assert.deepEqual(errors, []);
});

test("a workspace saved by an earlier Playground opens unchanged, and Studio starts with its guide", options, async () => {
  const page = await playground.browser.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const source = "contract MovedSingleSig(pubkey owner) { function spend(signature sig) { require(checkSig(sig, owner)); } }";
  const workspace = {
    projects: { studio: { name: "Studio", files: { "MovedSingleSig.ark": source } } },
    examples: {},
    defaults: {
      projects: { layerzero: {}, option: {}, bonds: {}, constant_product: {} },
      examples: { single_sig: {}, htlc: {}, escrow: {}, swap: {} },
    },
  };
  await page.addInitScript((saved) => localStorage.setItem("arkade-playground", JSON.stringify(saved)), workspace);
  await page.goto(`${playground.url}?view=studio`);
  await page.locator("#studio-host").getByRole("region", { name: "First chain guide" }).getByText("step 1 of 4").waitFor();
  await page.getByRole("tab", { name: "Source editor" }).click();
  await page.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  assert.equal(await page.locator("#current-file").textContent(), "studio/MovedSingleSig.ark");
  assert.equal(await page.evaluate(() => window.monaco.editor.getEditors()[0].getValue()), source);
  assert.deepEqual(await page.evaluate(() => JSON.parse(localStorage.getItem("arkade-playground"))), workspace);
  assert.deepEqual(errors, []);
});

