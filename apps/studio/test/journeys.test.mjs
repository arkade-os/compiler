import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { key, openStudio, startPlayground } from "./harness.mjs";

let playground;
before(async () => { playground = await startPlayground(); });
after(() => playground.close());
const options = { timeout: 90_000 };
const box = async (locator) => { const { x, y } = await locator.boundingBox(); return [Math.round(x), Math.round(y)]; };
const near = (a, b, slack = 3) => Math.abs(a[0] - b[0]) <= slack && Math.abs(a[1] - b[1]) <= slack;

test("J1 start from source: place htlc.ark with pending values, save one, and keep it across the editor", options, async () => {
  const { page, studio, props, toolbar, picker, node, tab, editor, errors } = await openStudio(playground);
  await tab("Source editor").click();
  await page.getByText("HTLC.ark", { exact: true }).click();
  await page.waitForFunction(() => window.monaco.editor.getEditors()[0].getValue().includes("contract HTLC"));
  await page.evaluate(() => {
    const active = window.monaco.editor.getEditors()[0];
    active.executeEdits("test", [{ range: active.getModel().getFullModelRange(), text: `${active.getValue()}\n// edited before Studio\n` }]);
    active.pushUndoStop();
  });
  await page.getByRole("button", { name: "Open in Studio" }).click();
  assert.equal(await tab("Studio").getAttribute("aria-selected"), "true");
  assert.match(await picker.getByLabel("Explorer contract").inputValue(), /htlc\/htlc\.ark$/);
  for (const field of ["sender", "receiver", "preimageHash", "refundTime"]) await picker.getByLabel(field, { exact: true }).waitFor();
  await picker.getByText("bytes20").waitFor();
  await picker.getByRole("button", { name: "Place contract" }).click();

  const htlc = node("Contract HTLC");
  await htlc.getByText("0 of 4 values set · 4 pending").waitFor();
  await htlc.getByText("Source · htlc/htlc.ark").waitFor();
  for (const path of ["claim", "refund"]) await studio.getByRole("button", { name: `Spend path ${path} of HTLC, operator-enforced` }).waitFor();
  await studio.getByRole("button", { name: "Spend path unilateral of HTLC, Bitcoin exit" }).waitFor();

  await props.getByLabel("receiver", { exact: true }).fill("not-a-key");
  await props.getByRole("button", { name: "Save values" }).click();
  await props.getByRole("alert").getByText(/receiver \(pubkey\)/).waitFor();
  await htlc.getByText("0 of 4 values set · 4 pending").waitFor();
  await props.getByLabel("receiver", { exact: true }).fill("");
  await props.getByLabel("sender", { exact: true }).fill(key);
  await props.getByRole("button", { name: "Save values" }).click();
  await htlc.getByText("1 of 4 values set · 3 pending").waitFor();

  const handle = await htlc.locator(".flow-card__title").boundingBox();
  await page.mouse.move(handle.x + 10, handle.y + 6);
  await page.mouse.down();
  await page.mouse.move(handle.x + 130, handle.y + 86, { steps: 6 });
  await page.mouse.up();
  const placed = await box(htlc);

  await toolbar.getByRole("button", { name: "Edit source" }).click();
  assert.equal(await tab("Source editor").getAttribute("aria-selected"), "true");
  assert.match(await page.locator("#current-file").textContent(), /htlc\.ark$/);
  const source = await editor();
  assert.match(source.text, /\/\/ edited before Studio/);
  assert.equal(source.canUndo, true);

  await tab("Studio").click();
  assert.equal(near(await box(htlc), placed), true, "the card moved while the editor was open");
  await props.getByRole("heading", { name: "HTLC", exact: true }).waitFor();
  assert.equal(await props.getByLabel("sender", { exact: true }).inputValue(), key);

  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem("arkade-studio-v2")));
  const before = await saved();
  await page.goto(`${playground.url}?view=studio`);
  await htlc.getByText("1 of 4 values set · 3 pending").waitFor();
  await props.getByRole("heading", { name: "HTLC", exact: true }).waitFor();
  assert.deepEqual(await saved(), before);
  assert.equal(await studio.getByRole("region", { name: "First chain guide" }).count(), 0);
  assert.deepEqual(errors, []);
});

test("J2 plan an open output: SingleSig.spend pays an HTLC that still has pending bindings", options, async () => {
  const { page, studio, props, toolbar, node, tab, addContract, simulate, run, settle, editor, errors } = await openStudio(playground);
  const source = (await editor()).text;
  await addContract("single_sig.ark");
  await addContract("htlc.ark");
  await node("Contract SingleSig").click();
  await toolbar.getByRole("button", { name: /^Spend…/ }).click();
  const menu = studio.getByRole("menu", { name: "Spend SingleSig through" });
  await menu.getByRole("menuitem", { name: /^unilateral.*Bitcoin exit/ }).waitFor();
  await menu.getByRole("menuitem", { name: /^spend.*Operator-enforced, declared in source/ }).click();

  const step = node("Transaction step spend");
  await studio.getByRole("button", { name: /^Output 0 of spend: No recipient, 10,000 sats, unresolved/ }).click();
  await props.getByText("Unresolved. No spent path constrains this output and no recipient is chosen.").waitFor();

  await settle();
  const from = await step.locator('[data-handleid="out:0"]').boundingBox();
  const to = await node("Contract HTLC").boundingBox();
  const cardsBefore = [await box(node("Contract SingleSig")), await box(node("Contract HTLC"))];
  await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x + 30, to.y + 30, { steps: 12 });
  await page.mouse.up();
  await studio.getByRole("button", { name: /^Output 0 of spend: HTLC, 10,000 sats, planned/ }).waitFor();
  await studio.locator(".flow-edge-label", { hasText: "out 0 · planned" }).waitFor();
  await props.getByText(/^Planned recipient\. No spent path constrains this output, so whoever builds the transaction chooses it\./).waitFor();
  await node("Contract HTLC").getByText("0 of 4 values set · 4 pending").waitFor();
  await node("Contract HTLC").getByText("Holds 10,000 sats · from a transaction").waitFor();
  assert.deepEqual([await box(node("Contract SingleSig")), await box(node("Contract HTLC"))], cardsBefore, "routing an output moved the cards");
  await props.getByRole("heading", { name: "Output 0 of spend" }).waitFor();
  assert.equal(await props.getByLabel("Output 0 recipient").locator("option", { hasText: "Contract · HTLC (values pending)" }).count(), 1);
  await toolbar.getByRole("button", { name: /^Spend this output next/ }).click();
  await studio.getByRole("menu", { name: "Spend HTLC through" }).getByRole("menuitem", { name: /^claim/ }).waitFor();
  await page.keyboard.press("Escape");
  await studio.getByRole("menu").waitFor({ state: "detached" });

  const stray = await node("Contract SingleSig").locator('[data-handleid="path:spend"]').boundingBox();
  await page.mouse.move(stray.x + stray.width / 2, stray.y + stray.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x + 30, to.y + 30, { steps: 12 });
  await page.mouse.up();
  await studio.getByRole("alert").getByText("Cannot connect. A spend path connects to a transaction step.").waitFor();

  await simulate("spend");
  assert.match(await run(), /Simulation passed/);
  await props.getByText("SingleSig.user").waitFor();
  await tab("Source editor").click();
  assert.equal((await editor()).text, source, "planning a route changed the source file");
  assert.deepEqual(errors, []);
});

test("J3 inspect an output-constrained contract: Escrow's paths name what fixes each payout", options, async () => {
  const { page, studio, props, toolbar, node, tab, addContract, editor, errors } = await openStudio(playground);
  await addContract("escrow.ark");
  const path = (name, kind = "operator-enforced") => studio.getByRole("button", { name: `Spend path ${name} of Escrow, ${kind}` });

  await path("complete").click();
  await props.getByRole("heading", { name: "Escrow.complete" }).waitFor();
  await props.getByText("Output 0 → constructor value partyBScript").waitFor();
  await props.getByText('require(tx.outputs[0].script == partyBScript, "output 0 not party B");').waitFor();
  await props.getByText("Output 1 → constructor value partyAScript").waitFor();
  await props.getByText("Output 0: amount").waitFor();

  await path("cancel").click();
  await props.getByText("Available once the operator's clock reaches timeoutAt.").waitFor();
  await props.getByText("Output 0 → constructor value partyAScript").waitFor();

  await path("unilateral", "Bitcoin exit").click();
  await props.getByText(/Bitcoin-enforced unilateral: signed by partyAPk and partyBPk, after the operator's exit delay/).waitFor();
  await props.getByText("Outputs are chosen by the signers. Packet and asset introspection do not apply on this path.").waitFor();

  await path("cancel").click();
  await toolbar.getByRole("button", { name: /^Use in a transaction/ }).click();
  await node("Transaction step cancel").waitFor();
  await path("complete").click();
  await toolbar.getByRole("button", { name: /^Use in a transaction/ }).click();
  for (const index of [0, 1]) await studio.getByRole("button", { name: new RegExp(`^Output ${index} of complete: .*enforced$`) }).waitFor();
  await studio.getByRole("button", { name: /^Output 0 of complete/ }).click();
  await props.locator("#output-0").getByText(/^Enforced\. A spent contract fixes this output\./).waitFor();
  await props.getByRole("button", { name: "Go to source, line 37" }).click();
  assert.equal(await tab("Source editor").getAttribute("aria-selected"), "true");
  assert.match(await page.locator("#current-file").textContent(), /escrow\.ark$/);
  assert.equal((await editor()).line, 37);

  await page.evaluate(() => {
    const active = window.monaco.editor.getEditors()[0];
    active.executeEdits("test", [{ range: active.getModel().getFullModelRange(), text: active.getValue().replace("function cancel()", "function refundAfterTimeout()") }]);
  });
  await tab("Studio").click();
  await path("refundAfterTimeout").waitFor();
  await node("Transaction step cancel").locator('[aria-label="Has errors"]').waitFor();
  await studio.getByRole("tab", { name: /^Problems/ }).click();
  await studio.locator(".diagnostic-item", { hasText: 'cancel: input 0 spends Escrow through "cancel", which its source no longer declares.' }).waitFor();
  await path("cancel", "not in source").waitFor();
  assert.equal(await path("cancel").count(), 0);
  assert.equal(await studio.locator('[data-node-kind="card"]').count(), 1);
  assert.deepEqual(errors, []);
});

test("J4 build a chain on first use: two spends across three contracts, both simulated", options, async () => {
  const { page, studio, props, node, compiled, run, errors } = await openStudio(playground, { guide: true });
  const guide = studio.getByRole("region", { name: "First chain guide" });
  const act = (name) => guide.getByRole("button", { name, exact: true }).click();
  await guide.getByText("step 1 of 4").waitFor();
  await act("Place a contract");
  await node("Contract Vault1").waitFor();
  await guide.getByText("step 2 of 4").waitFor();
  await act("Add a spend");
  await node("Transaction step spend1").waitFor();
  await guide.getByRole("heading", { name: "Route output 0 of spend1" }).waitFor();
  await act("Send it to a new contract");
  await node("Contract Vault2").waitFor();
  await act("Add the second spend");
  await node("Transaction step spend2").waitFor();
  await act("Send it to a new contract");
  await node("Contract Vault3").waitFor();
  await guide.getByText("step 4 of 4").waitFor();

  await studio.getByRole("button", { name: /^Output 0 of spend1: Vault2, 10,000 sats, enforced/ }).waitFor();
  assert.equal(await studio.locator(".flow-edge-label", { hasText: "out 0 · enforced" }).count(), 2);
  await node("Transaction step spend2").getByText("Vault2").waitFor();
  await compiled();

  for (const name of ["spend1", "spend2"]) {
    await act(`Simulate ${name}`);
    await props.getByRole("heading", { name }).waitFor();
    assert.match(await run(), /Simulation passed/);
  }
  const contract = props.getByRole("region", { name: "Contract checks" });
  await contract.locator("summary", { hasText: /^\d+ passing rows$/ }).click();
  await contract.getByText(/new Vault3\(owner\)/).waitFor();
  await act("Finish");
  await guide.waitFor({ state: "hidden" });
  await page.reload();
  await node("Contract Vault3").waitFor();
  assert.equal(await guide.count(), 0);
  assert.deepEqual(errors, []);
});

test("J5 inspect an atomic spend: both inputs and outputs together, passing and failing runs", options, async () => {
  const { studio, props, node, drawer, example, simulate, run, failures, errors } = await openStudio(playground);
  await example("Escrow + OrderBook");
  const step = node("Transaction step fill");
  assert.deepEqual(await step.locator('[aria-label="Inputs of fill"] .flow-row__name').allInnerTexts(), ["Escrow · fill", "OrderBook · fill"]);
  assert.deepEqual((await step.locator('[aria-label="Outputs of fill"] .flow-row').allInnerTexts()).map((text) => text.replace(/\s+/g, " ")),
    ["out 0 FilledEscrow enforced", "out 1 taker-payout enforced", "out 2 extension · packets", "out 3 anchor · P2A"]);

  await step.click();
  await drawer("Arkade source").click();
  const code = studio.locator(".code-content");
  await code.getByText("require(tx.inputs[1].value == 4000);").waitFor();
  await code.getByText("require(tx.outputs[0].script == new FilledEscrow(settlementKey));").waitFor();
  await code.getByText("// Graph peer: order-book (input 1, asset bid-asset)").waitFor();

  await simulate("fill");
  assert.match(await run(), /Simulation passed/);
  await props.getByLabel("Input 0 makerSig").selectOption("missing");
  await props.getByText("This run differs from the plan. The graph is unchanged.").waitFor();
  assert.match(await run(), /Simulation failed .* \d+ not reached First failing check: require\(checkSig\(makerSig, maker\)\);/);
  const first = props.locator(".simulation-check.is-first");
  await first.getByText("require(checkSig(makerSig, maker));").waitFor();
  await first.getByText("The operator stops evaluating here. Later rows are shown for context.").waitFor();
  assert.equal(await failures().filter({ hasText: "Input 1" }).count(), 0);
  const contract = props.getByRole("region", { name: "Contract checks" });
  await contract.locator("summary", { hasText: /^\d+ passed, and \d+ more would pass after the stop$/ }).click();
  await contract.locator(".simulation-check.is-context").first().getByText("Not reached: evaluation stopped above. It would pass.").waitFor();
  assert.equal(await contract.locator(".simulation-check.is-context", { hasText: "Input 1" }).count(), 0);
  await props.getByRole("button", { name: "Reset to plan" }).click();
  assert.match(await run(), /Simulation passed/);
  assert.deepEqual(errors, []);
});

test("J6 bring external value into a simulation: sats and an asset from an Arkade fixture", options, async () => {
  const { props, node, example, simulate, run, errors } = await openStudio(playground);
  await example("Funded asset spend");
  await node("Funding input Alice's virtual output").getByText("10,000 sats · 12 TOKEN").waitFor();
  await node("Funding input Alice's virtual output").getByText("Arkade virtual output · fixture").waitFor();
  await node("Contract Sale").getByText("Holds 10,000 sats · 12 TOKEN · funding input").waitFor();
  await node("Transaction step settle").getByText("Buyer").waitFor();

  await simulate("settle");
  assert.match(await run(), /Simulation passed/);
  await props.getByText("Transfer TOKEN").waitFor();
  await props.getByText("12 unit(s) in, 12 out.").waitFor();
  await props.getByText(/in 0 · Sale · 10,000 sats · 12 TOKEN from funding input Alice's virtual output/).waitFor();

  await props.getByText("Funding for this run").click();
  await props.getByLabel("Input 0 TOKEN units").fill("11");
  assert.match(await run(), /Simulation failed/);
  const first = props.locator(".simulation-check.is-first");
  await first.getByText(/require\(tx\.inputs\[0\]\.assets\.lookup\(AssetId \{.*\}\) == 12\);/).waitFor();
  await first.getByText(/= 11 units/).waitFor();
  await props.getByText(/1 unit\(s\) of TOKEN leave in outputs, but no input carries them/).waitFor();
  assert.deepEqual(errors, []);
});

test("J7 trace Bitcoin funding and recovery: the exit moves from blocked to eligible as blocks advance", options, async () => {
  const { studio, props, drawer, example, simulate, run, failures, errors } = await openStudio(playground);
  await example("Bitcoin funding and exit");
  await drawer("Timeline").click();
  const bitcoin = studio.getByLabel("Bitcoin lane");
  const arkade = studio.getByLabel("Arkade lane");
  const event = (lane, title) => lane.locator(".timeline-event", { hasText: title });
  await event(bitcoin, "Funding: Onchain deposit").getByText("Mined at height 100. 1 confirmation(s) at height 100.").waitFor();
  const boarding = event(bitcoin, "boarding: boarding in a new batch");
  assert.equal(await boarding.getAttribute("data-status"), "ready");
  assert.equal(await event(arkade, "Virtual output created by boarding").getAttribute("data-status"), "blocked");
  await boarding.getByText("Passed: 1 confirmation(s) of the funding transaction (scenario assumption), counted from mined at height 100 (1 of 1).").waitFor();
  await boarding.getByRole("button", { name: "Confirm in scenario (mines 1 block)" }).click();
  await boarding.getByText(/^Confirmed at height 101,/).waitFor();
  assert.equal(await event(arkade, "Virtual output created by boarding").getAttribute("data-status"), "done");
  const spend = event(arkade, "spend: operator-enforced spend");
  assert.equal(await spend.getAttribute("data-status"), "ready");
  const clocks = studio.getByRole("status", { name: "Scenario clocks" });
  await clocks.getByText("Next eligible: spend: operator-enforced spend.").waitFor();

  await studio.getByLabel("Operator available").uncheck();
  assert.equal(await spend.getAttribute("data-status"), "blocked");
  await spend.getByText("the operator's signature").waitFor();
  await clocks.getByText("Nothing is ready. spend: operator-enforced spend waits for the operator's signature.").waitFor();
  await spend.getByText("operator availability (scenario setting)").waitFor();

  const exit = event(bitcoin, "unilateral: Bitcoin exit");
  assert.equal(await exit.getAttribute("data-status"), "blocked");
  await exit.getByText("the output to be published onchain").waitFor();
  await exit.getByRole("button", { name: "Start exit (mines 1 block)" }).click();
  await exit.getByText("1024 s of median time past (exit delay, set by the operator)").waitFor();
  await exit.getByText("confirmation of the output at height 102").waitFor();
  await exit.getByText("Bitcoin median time past (BIP68 relative lock, 512 s units)").waitFor();
  await exit.getByText(/^0 of 1024 s/).waitFor();
  assert.equal(await exit.getAttribute("data-status"), "blocked");

  await simulate("unilateral");
  assert.match(await run(), /Simulation failed/);
  await failures().getByText(/relative lock not reached: 0 of 1024 s of median time past since confirmation at height 102/).waitFor();
  await props.getByText(/^First failing check: Input 0 · SingleSig\.unilateral: tapscript leaf unilateral \(relative lock not reached/).waitFor();

  const advance = studio.getByRole("button", { name: "+1 block", exact: true });
  await advance.click();
  await exit.getByText(/^600 of 1024 s/).waitFor();
  assert.equal(await exit.getAttribute("data-status"), "blocked");
  await advance.click();
  assert.equal(await exit.getAttribute("data-status"), "ready");
  await clocks.getByText("height 104").waitFor();
  await exit.getByText(/^Passed: 1024 s of median time past .* \(1024 of 1024 s\)\.$/).waitFor();
  await clocks.getByText("Next eligible: unilateral: Bitcoin exit.").waitFor();
  assert.match(await run(), /Simulation passed/);
  await props.getByText(/Signed by user, relative lock satisfied\./).waitFor();
  assert.equal(await spend.getAttribute("data-status"), "blocked");
  assert.deepEqual(errors, []);
});

test("J12 spend an onchain output: a Bitcoin UTXO with an asset funds a contract, and its spend pays a miner fee and confirms on Bitcoin", options, async () => {
  const { studio, props, node, drawer, example, simulate, run, pick, errors } = await openStudio(playground);
  await example("Onchain contract spend");
  await node("Funding input Onchain UTXO").getByText("50,000 sats · 12 TOKEN").waitFor();
  await node("Contract Alice").getByText("Holds 50,000 sats · 12 TOKEN · funding input · onchain").waitFor();
  const step = node("Transaction step pay");
  await step.getByText("Arkade transaction, onchain · 1 in / 1 out · 50,000 sats").waitFor();
  await step.getByText("extension · packets").waitFor();
  assert.equal(await step.getByText("anchor · P2A").count(), 0);
  await pick("pay");
  await props.getByLabel("Satoshi balance").getByText("Miner fee 1,000 sats").waitFor();
  await props.getByText("output 1 is the extension that carries packets. An onchain transaction carries no anchor.", { exact: false }).waitFor();

  await simulate("pay");
  assert.match(await run(), /Simulation passed/);
  await props.getByText("50000 in, 49000 out, fee 1000.").waitFor();
  await props.getByText(/asset support for onchain contracts is planned/).waitFor();
  assert.equal(await props.getByText(/P2A anchor/).count(), 0);
  await props.getByRole("button", { name: "Close simulation" }).click();

  await drawer("Timeline").click();
  const bitcoin = studio.getByLabel("Bitcoin lane");
  const event = (title) => bitcoin.locator(".timeline-event", { hasText: title });
  const pay = event("pay: operator-enforced spend, onchain");
  assert.equal(await pay.getAttribute("data-status"), "ready");
  assert.equal(await studio.getByLabel("Arkade lane").locator(".timeline-event", { hasText: "Batch expiry" }).count(), 0);
  // The Bitcoin-enforced path has nothing to unroll: it waits for its relative lock alone.
  const direct = event("unilateral: Bitcoin-enforced spend");
  await direct.getByText("confirmation of the output at height 100").waitFor();
  assert.equal(await direct.getByRole("button", { name: /^Start exit/ }).count(), 0);
  await studio.getByLabel("Operator available").uncheck();
  assert.equal(await pay.getAttribute("data-status"), "blocked");
  await studio.getByLabel("Operator available").check();
  await pay.getByRole("button", { name: "Confirm in scenario (mines 1 block)" }).click();
  await pay.getByText(/^Confirmed at height 101,/).waitFor();
  assert.deepEqual(errors, []);
});

test("J13 leave in a collaborative exit: a batch pays an onchain output, with the operator, and the change stays virtual", options, async () => {
  const { studio, props, node, drawer, addContract, example, simulate, run, errors } = await openStudio(playground);
  await addContract("single_sig.ark", { user: key });
  await studio.locator(".palette").getByRole("button", { name: "Collaborative exit", exact: true }).click();
  const step = node("Transaction step spend");
  await step.getByText("Batch: collaborative exit · 1 in / 1 out · 10,000 sats").waitFor();
  await props.getByRole("heading", { name: "Output 0 of spend" }).waitFor();
  assert.equal(await props.getByLabel("Output 0 is created as").inputValue(), "onchain");
  await props.getByText("This is offboarding, also called a collaborative exit.", { exact: false }).waitFor();
  await props.getByRole("button", { name: "New recipient key" }).click();
  await studio.getByRole("button", { name: /^Output 0 of spend: Recipient 1, 10,000 sats, onchain, planned/ }).waitFor();
  await props.getByLabel("Output 0 sats").fill("9500");
  await props.getByLabel("Satoshi balance").getByText("Batch fee 500 sats").waitFor();

  // The one choice on the output decides the flow: a virtual output would make the same step a renewal.
  await props.getByLabel("Output 0 is created as").selectOption("virtual");
  await step.getByText("Batch: renewal · 1 in / 1 out · 10,000 sats").waitFor();
  await props.getByLabel("Output 0 is created as").selectOption("onchain");
  await step.getByText("Batch: collaborative exit · 1 in / 1 out · 10,000 sats").waitFor();

  await simulate("spend");
  assert.match(await run(), /Simulation passed/);
  await props.getByText("10000 in, 9500 out, fee 500.").waitFor();
  await props.getByRole("button", { name: "Close simulation" }).click();
  await drawer("Timeline").click();
  const event = (lane, title) => studio.getByLabel(`${lane} lane`).locator(".timeline-event", { hasText: title });
  const exit = event("Arkade", "spend: collaborative exit in a new batch");
  const paid = event("Bitcoin", "Onchain output paid by a collaborative exit");
  assert.deepEqual([await exit.getAttribute("data-status"), await paid.getAttribute("data-status")], ["ready", "blocked"]);
  await studio.getByLabel("Operator available").uncheck();
  await exit.getByText("the operator's signature").waitFor();
  await studio.getByLabel("Operator available").check();
  await exit.getByRole("button", { name: "Confirm in scenario (mines 1 block)" }).click();
  await paid.getByText("Paid on Bitcoin since the commitment transaction confirmed at height 101.").waitFor();

  await example("Collaborative exit");
  await node("Transaction step offboard").getByText("Batch: renewal, collaborative exit · 1 in / 2 out · 50,000 sats").waitFor();
  await studio.getByRole("button", { name: /^Output 0 of offboard: Cold wallet, 30,000 sats, onchain, planned/ }).waitFor();
  await node("Contract Alice #2").getByText("Holds 19,500 sats · from a transaction").waitFor();
  assert.deepEqual(errors, []);
});

test("J8 run an asset lifecycle from transactions: issue, reissue, transfer, burn, and a missing control input", options, async () => {
  const { studio, props, toolbar, node, example, simulate, run, failures, settle, errors } = await openStudio(playground);
  await example("Asset lifecycle", { fit: false });
  await props.getByRole("heading", { name: "issue", exact: true }).waitFor();
  // Four transactions do not fit at a readable zoom, so the example opens on its first step instead of shrinking.
  const zoom = async () => Number((await studio.locator(".flow-zoom").innerText()).replace("%", ""));
  assert.equal(await zoom() >= 50, true, "the example opened too small to read");
  await node("Transaction step issue").locator(".flow-card__title").click({ trial: true });
  await studio.getByRole("button", { name: "Fit graph" }).click();
  await settle();
  assert.equal(await zoom() < 50, true, "Fit graph did not show the whole graph");
  await studio.locator(".outline-item").filter({ hasText: /^burn$/ }).click();
  await studio.getByRole("button", { name: "Zoom to selection" }).click();
  await settle();
  assert.equal(await zoom() >= 50, true, "zooming to the selection did not make it readable");
  await node("Transaction step burn").locator(".flow-card__title").click({ trial: true });
  // Zoomed in as far as it goes, an item picked in the outline still comes wholly into view.
  while (await zoom() < 200) { await studio.getByRole("button", { name: "Zoom in" }).click(); await settle(); }
  await studio.locator(".outline-item").filter({ hasText: /^Customer$/ }).click();
  await settle();
  const [canvas, customer] = [await studio.locator(".studio-flow").boundingBox(), await node("Contract Customer").boundingBox()];
  assert.ok(customer.x >= canvas.x && customer.y >= canvas.y && customer.x + customer.width <= canvas.x + canvas.width && customer.y + customer.height <= canvas.y + canvas.height,
    `Customer at ${JSON.stringify(customer)} is not inside ${JSON.stringify(canvas)}`);
  assert.equal(await zoom() >= 50, true);
  await studio.getByRole("button", { name: "Fit graph" }).click();
  await settle();
  const equation = (label) => props.getByLabel(`${label} balance`);
  const select = (name) => node(`Transaction step ${name}`).click();

  await select("issue");
  assert.equal(await equation("TOKEN").innerText(), "0 input + 1000 issued = 1000 output + 0 burned");
  assert.equal(await equation("CTRL").innerText(), "0 input + 1 issued = 1 output + 0 burned");
  await props.getByText(/Draft reference: issued here\./).first().waitFor();
  await props.getByText("Supply controlled by CTRL: a reissue must spend CTRL in the same transaction.").waitFor();
  await props.getByText(/Asset packet preview: type 0, 2 group\(s\)/).waitFor();

  await select("reissue");
  assert.equal(await equation("TOKEN").innerText(), "1000 input + 500 issued = 1500 output + 0 burned");
  await props.getByText(/\+500 unit\(s\)\. Control asset CTRL is spent by input 1 and continues to output 1\./).waitFor();
  await props.getByText(/Simulated ID [0-9a-f]{64}:1/).waitFor();
  await select("transfer");
  assert.equal(await equation("TOKEN").innerText(), "1500 input + 0 issued = 1500 output + 0 burned");
  await select("burn");
  assert.equal(await equation("TOKEN").innerText(), "1200 input + 0 issued = 1000 output + 200 burned");

  for (const name of ["issue", "reissue", "transfer", "burn"]) {
    await simulate(name);
    assert.match(await run(), /Simulation passed/, name);
    await props.getByRole("button", { name: "Close simulation" }).click();
  }

  await select("burn");
  await props.getByRole("button", { name: "Remove burn of TOKEN" }).click();
  await props.getByText(/200 unit\(s\) of TOKEN are spent but not allocated to any output\. They would be lost\./).first().waitFor();
  // The error lengthens the status and wraps the header to a second row, which must not move the view the user chose.
  await settle();
  assert.equal(await zoom() < 50, true, "a plan error refitted the canvas");
  await toolbar.getByRole("button", { name: /^Simulate/ }).click();
  assert.match(await run(), /Simulation failed .*First failing check: 200 unit\(s\) of TOKEN are spent but not allocated/);
  await props.getByRole("button", { name: "Close simulation" }).click();

  await select("reissue");
  await props.getByRole("button", { name: "Remove input 1" }).click();
  await props.getByText("control asset CTRL is not spent in the tx").waitFor();
  await toolbar.getByRole("button", { name: /^Simulate/ }).click();
  assert.match(await run(), /Simulation failed/);
  await failures().filter({ hasText: "Reissue TOKEN" }).getByText("control asset CTRL is not spent in the tx").waitFor();
  assert.deepEqual(errors, []);
});

test("J9 carry state forward in packets: 1, 2, 3, then a skipped value, a missing packet and a wrong successor", options, async () => {
  const { page, studio, props, node, tab, example, simulate, run, errors } = await openStudio(playground);
  await example("Packet counter");
  await props.getByRole("heading", { name: "increment #1" }).waitFor();
  for (const index of [1, 2, 3]) await node(`Contract Counter #${index}`).waitFor();
  const cards = studio.locator('[data-node-kind="card"]');
  assert.deepEqual(await cards.locator(".flow-card__state").allInnerTexts(),
    ["State · packet 2: value = 1", "State · packet 2: value = 2", "State · packet 2: value = 3"]);

  await node("Transaction step increment #1").click();
  const flow = props.getByLabel("State transition");
  await flow.getByText("value = 1 (0x01)").waitFor();
  await flow.getByText("value = 2 (0x02)").waitFor();
  await flow.getByText("Output 0", { exact: true }).waitFor();
  await flow.getByText(/funding input Counter at 1/).waitFor();
  await props.getByText("Input 0: reads packet state").waitFor();
  await props.getByText("Input 0: pins the successor").waitFor();

  await simulate("increment #2");
  assert.match(await run(), /Simulation passed/);
  await simulate("increment #1");
  assert.match(await run(), /Simulation passed/);

  const first = props.locator(".simulation-check.is-first");
  await props.getByText("Mock transaction", { exact: true }).first().click();
  await props.getByLabel("Packet 2 value").fill("3");
  assert.match(await run(), /Simulation failed/);
  await first.getByText("CounterRules.increments();").waitFor();
  await first.getByText(/OP_NUMEQUALVERIFY failed/).waitFor();
  await first.getByText("Read: tx.inputs[0].packet(2) = 0x01; tx.packet(2) = 0x03").waitFor();

  await props.getByRole("button", { name: "Reset to plan" }).click();
  await props.getByRole("button", { name: "Omit packet 2" }).click();
  assert.match(await run(), /Simulation failed/);
  await first.getByText(/OP_VERIFY failed/).waitFor();
  await first.getByText("Read: tx.inputs[0].packet(2) = 0x01; tx.packet(2) = absent").waitFor();

  await props.getByRole("button", { name: "Reset to plan" }).click();
  await props.getByLabel("Output 0 mock recipient").selectOption({ label: "Recipient · Elsewhere" });
  assert.match(await run(), /Simulation failed/);
  await first.getByText("CounterRules.persists();").waitFor();
  await first.getByText(/OP_EQUALVERIFY failed/).waitFor();
  await first.getByRole("button", { name: "studio_examples/counter.ark, line 6" }).click();
  assert.equal(await tab("Source editor").getAttribute("aria-selected"), "true");
  assert.match(await page.locator("#current-file").textContent(), /counter\.ark$/);
  assert.deepEqual(errors, []);
});

test("J10 change supply from a graph-authored contract: issue, reissue and burn in generated paths", options, async () => {
  const { studio, props, drawer, example, pick, simulate, run, failures, errors } = await openStudio(playground);
  await example("Mint authority");
  await props.getByRole("heading", { name: "mint", exact: true }).waitFor();
  const equation = (label) => props.getByLabel(`${label} balance`);
  assert.equal(await equation("BADGE").innerText(), "0 input + 21 issued = 21 output + 0 burned");
  await props.getByText("Supply controlled by CTRL: a reissue must spend CTRL in the same transaction.").first().waitFor();
  await studio.getByRole("button", { name: /^Output 1 of mint: Member, 330 sats · 21 BADGE, enforced/ }).waitFor();

  await drawer("Arkade source").click();
  const code = studio.locator(".code-content");
  await code.getByText("function mint(signature issuerSig, AssetGroup studioIssue0) {").waitFor();
  for (const line of ["require(studioIssue0.isFresh);", "require(studioIssue0.sumOutputs == 21);", "require(tx.outputs[1].assets.lookup(studioIssue0.assetId) == 21);"]) {
    await code.getByText(line, { exact: true }).waitFor();
  }
  await code.getByText(/require\(studioIssue0\.controlIs\(AssetId \{ txid: 0xefcdab8967452301/).waitFor();

  for (const name of ["mint", "reissue", "burn"]) {
    await simulate(name);
    assert.match(await run(), /Simulation passed/, name);
    await props.getByRole("button", { name: "Close simulation" }).click();
  }
  await pick("reissue");
  assert.equal(await equation("POINTS").innerText(), "1000 input + 500 issued = 1500 output + 0 burned");
  await pick("burn");
  assert.equal(await equation("POINTS").innerText(), "1000 input + 0 issued = 700 output + 300 burned");

  // The path takes the issued group's position as a witness. Naming the control asset's group fails its first use.
  await simulate("mint");
  await props.getByLabel("Input 0 studioIssue0").fill("0");
  assert.match(await run(), /Simulation failed .*First failing check: require\(tx\.outputs\[1\]\.assets\.lookup\(studioIssue0\.assetId\) == 21\);/);
  await failures().filter({ hasText: "studioIssue0.assetId" }).getByText(/OP_VERIFY failed/).waitFor();
  assert.deepEqual(errors, []);
});

test("J11 renew before expiry: the renewal path opens on the operator's clock, starts a new batch, and an expired output cannot be spent offchain", options, async () => {
  const { studio, props, drawer, example, pick, simulate, run, failures, errors } = await openStudio(playground);
  await example("Expiry and renewal");
  await props.getByRole("heading", { name: "renew", exact: true }).waitFor();
  await props.getByText("Batch: renewal").waitFor();
  await props.getByText("A registration proof pairs output k with this step's input k. The proof's own input 0 carries the message, so a path reads its input as k + 1.").waitFor();
  await studio.getByRole("button", { name: /^Output 0 of renew: RenewableVault #2, 19,700 sats, enforced/ }).waitFor();

  await studio.getByRole("button", { name: "Spend path renew of RenewableVault #1, operator-enforced" }).click();
  await props.getByText("Opens renewalWindow seconds before the spent output's batch expires.").waitFor();
  await props.getByText(/^Runs only in a registration proof, the request that moves this output into a new batch\./).waitFor();

  await drawer("Timeline").click();
  const arkade = studio.getByLabel("Arkade lane");
  const bitcoin = studio.getByLabel("Bitcoin lane");
  const event = (lane, title) => lane.locator(".timeline-event", { hasText: title });
  const renew = event(arkade, "renew: renewal in a new batch");
  assert.equal(await renew.getAttribute("data-status"), "blocked");
  await renew.getByText(/the operator's clock to reach 2027-01-16 08:00 UTC, 86400 s before the batch expiry/).waitFor();
  const expiry = event(arkade, "Batch expiry: Vault's virtual output");
  assert.equal(await expiry.getAttribute("data-status"), "upcoming");
  await expiry.getByText(/^Expires 2027-01-17 08:00 UTC\. Renew before then, or the operator can sweep it\./).waitFor();

  await simulate("renew");
  assert.match(await run(), /Simulation failed .*First failing check: require\(checkTime\(this\.expiry - renewalWindow\), "renewal window not open"\);/);
  await props.getByRole("button", { name: "Close simulation" }).click();

  await studio.getByRole("button", { name: "+144 blocks", exact: true }).click();
  assert.equal(await renew.getAttribute("data-status"), "ready");
  await renew.getByText(/^Passed: the operator's clock to reach 2027-01-16 08:00 UTC/).waitFor();
  await simulate("renew");
  assert.match(await run(), /Simulation passed/);
  await props.getByText('require(tx.proof.field("type") == "register", "not a registration proof");').waitFor();
  await props.getByText(/Read: this\.tunnel\(0\) = output 0 against input 1/).waitFor();
  await props.getByText("Mock transaction", { exact: true }).first().click();
  await props.getByLabel("Output 0 mock sats").fill("19000");
  assert.match(await run(), /Simulation failed .*"fee above the bound"\);/);
  await props.getByRole("button", { name: "Close simulation" }).click();

  await renew.getByRole("button", { name: "Confirm in scenario (mines 1 block)" }).click();
  assert.equal(await renew.getAttribute("data-status"), "done");
  await event(arkade, "Batch expiry: RenewableVault #2 (batch of renew)").getByText(/^Expires 2027-01-23 08:07 UTC\./).waitFor();
  await event(arkade, "Virtual output: Vault's virtual output").getByText(/^Spent by renew at height \d+\.$/).waitFor();
  assert.equal(await event(arkade, "spend: operator-enforced spend").getAttribute("data-status"), "ready");
  // Selected through the outline: after a step was picked there, a neighbouring card can sit partly outside the canvas.
  await pick("RenewableVault #2");
  await props.getByText(/^Expires 2027-01-23 08:07 UTC/).waitFor();

  // Left alone, the renewed output expires too: the operator then rejects the offchain spend and can sweep the batch.
  for (let day = 0; day < 8; day++) await studio.getByRole("button", { name: "+144 blocks", exact: true }).click();
  const spend = event(arkade, "spend: operator-enforced spend");
  assert.equal(await spend.getAttribute("data-status"), "blocked");
  await spend.getByText("a renewal: this input's batch has expired").waitFor();
  await simulate("spend");
  assert.match(await run(), /Simulation failed/);
  await failures().filter({ hasText: "Input 0: expired" }).getByText(/The operator rejects an offchain spend of an expired virtual output; a renewal can still recover it\./).waitFor();
  const sweep = event(bitcoin, "Sweep: RenewableVault #2 (batch of renew)");
  await sweep.getByRole("button", { name: "Sweep in scenario (mines 1 block)" }).click();
  await sweep.getByText(/^Swept at height \d+\. Its outputs can no longer exit unilaterally\.$/).waitFor();
  assert.deepEqual(errors, []);
});
