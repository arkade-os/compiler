import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { unzipSync, strFromU8 } from "fflate";
import { chromium } from "playwright";
import { preview } from "vite";

test("production Studio edits, compiles, exports, and simulates the atomic swap", { timeout: 60_000 }, async (t) => {
  const server = await preview({ preview: { host: "127.0.0.1", port: 0, strictPort: true } });
  t.after(() => server.close());
  const { port } = server.httpServer.address();
  const browser = await chromium.launch({ executablePath: process.env.STUDIO_CHROMIUM_PATH });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.addInitScript(() => {
    let previousOrderBookData;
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
            if (window.dragTracking.active && props.data !== previousOrderBookData) window.dragTracking.unrelatedUpdates += 1;
            previousOrderBookData = props.data;
          }
          visit(fiber.child);
          visit(fiber.sibling);
        }
        visit(root.current);
      },
    };
  });
  await page.goto(`http://127.0.0.1:${port}`);

  const compiled = page.locator(".compiler-status.ready");
  const code = page.locator(".code-content");
  await compiled.waitFor();
  assert.match(await code.textContent(), /contract Escrow/);
  const firstLine = await page.locator(".code-line").first().boundingBox();
  const thirdLine = await page.locator(".code-line").nth(2).boundingBox();
  assert.ok(firstLine && thirdLine && thirdLine.y > firstLine.y);
  await page.getByRole("button", { name: "Artifact JSON", exact: true }).click();
  assert.match(await code.textContent(), /"contractName": "Escrow"/);
  assert.match(await code.textContent(), /"codeHash": "sha256:/);
  await page.getByRole("button", { name: "Arkade source", exact: true }).click();
  if (process.env.STUDIO_SCREENSHOT) await page.screenshot({ path: process.env.STUDIO_SCREENSHOT });

  const [exported] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Export project", exact: true }).click(),
  ]);
  assert.equal(exported.suggestedFilename(), "arkade-studio-project.zip");
  const files = unzipSync(new Uint8Array(await readFile(await exported.path())));
  const artifact = JSON.parse(strFromU8(files["artifacts/Escrow.json"]));
  const successor = JSON.parse(strFromU8(files["artifacts/FilledEscrow.json"]));
  assert.equal(artifact.contracts.FilledEscrow, successor.codeHash);
  assert.match(strFromU8(files["source/OrderBook.ark"]), /Graph transition: atomic-fill/);
  assert.equal(JSON.parse(strFromU8(files["graph.json"])).transitions[0].id, "atomic-fill");

  const escrow = page.getByLabel("Graph actor Escrow", { exact: true });
  const escrowExit = page.getByLabel("Graph exit Escrow refund", { exact: true });
  await escrow.click();
  const actorBefore = await escrow.boundingBox();
  const exitBefore = await escrowExit.boundingBox();
  assert.ok(actorBefore && exitBefore);
  const startX = actorBefore.x + 75;
  const startY = actorBefore.y + 25;
  await page.mouse.move(startX, startY);
  await page.mouse.down();
  await page.mouse.move(startX + 12, startY + 6, { steps: 3 });
  await page.evaluate(() => { window.dragTracking.active = true; });
  await page.mouse.move(startX + 55, startY + 35, { steps: 12 });
  await page.evaluate(() => new Promise(requestAnimationFrame));
  const actorDuring = await escrow.boundingBox();
  const exitDuring = await escrowExit.boundingBox();
  assert.ok(actorDuring.x > actorBefore.x + 40);
  assert.ok(Math.abs(actorDuring.x - actorBefore.x - (exitDuring.x - exitBefore.x)) < 1);
  assert.ok(await page.evaluate(() => window.dragTracking.observed));
  assert.equal(await page.evaluate(() => window.dragTracking.unrelatedUpdates), 0);
  await page.evaluate(() => { window.dragTracking.active = false; });
  await page.mouse.up();
  await page.locator('[aria-label="Graph transition Atomic fill"]').click();

  const amount = page.getByLabel("Output 0 satoshis", { exact: true });
  await amount.fill("4001");
  await page.locator(".compiler-status.invalid").waitFor();
  assert.ok(await page.getByRole("button", { name: "Export project", exact: true }).isDisabled());
  assert.equal(await code.count(), 0);
  assert.equal(await page.locator(".flow-card--transition.has-issue").count(), 1);
  await page.getByRole("button", { name: /Diagnostics/ }).click();
  await page.locator(".diagnostic-list").getByText(/Satoshis must balance/).waitFor();
  await amount.fill("4000");
  await compiled.waitFor();
  assert.ok(Math.abs((await escrow.boundingBox()).x - actorDuring.x) < 1);

  await page.getByRole("button", { name: "Simulate path", exact: true }).click();
  assert.equal(await page.locator(".flow-card.is-active").count(), 5);
  const run = page.getByRole("button", { name: "Run simulation", exact: true });
  await run.click();
  await page.locator(".simulation-outcome").getByText("Simulation passed").waitFor();
  await page.getByLabel("Input 0 preimage", { exact: true }).fill("feed");
  await run.click();
  await page.locator(".simulation-outcome").getByText("Simulation failed").waitFor();
  await page.locator(".simulation-check.is-failed").getByText(/hashlock/).waitFor();
  await page.getByRole("button", { name: "Close simulation", exact: true }).click();

  await page.locator('[aria-label="Graph exit Order refund"]').click();
  await page.locator(".run-button").getByText("Simulate exit").click();
  await run.click();
  await page.locator(".simulation-outcome").getByText("Simulation passed").waitFor();
  await page.getByLabel("Seconds since mock confirmation", { exact: true }).fill("1");
  await run.click();
  await page.locator(".simulation-outcome").getByText("Simulation failed").waitFor();
  await page.getByRole("button", { name: "Close simulation", exact: true }).click();

  await page.getByRole("button", { name: "Contract actor", exact: true }).dragTo(
    page.locator(".react-flow__pane"), { targetPosition: { x: 25, y: 25 } },
  );
  await page.locator('[aria-label="Graph actor Actor1"]').waitFor();
  await compiled.waitFor();

  const source = await page.locator('[aria-label="Graph actor Actor1"] .react-flow__handle.source:not(.flow-port--exit)').boundingBox();
  const target = await page.locator('.flow-card--transition .react-flow__handle.target').boundingBox();
  assert.ok(source && target);
  await page.mouse.move(source.x + source.width / 2, source.y + source.height / 2);
  await page.mouse.down();
  await page.mouse.move(target.x + target.width / 2, target.y + target.height / 2, { steps: 12 });
  await page.mouse.up();
  await page.locator(".flow-card--transition").getByText("3 in / 2 out", { exact: true }).waitFor();
  await page.locator(".compiler-status.invalid").waitFor();
  assert.ok(await page.locator('[aria-label="Graph actor Actor1"] .flow-card.has-issue').count());

  await page.locator('input[type="file"]').setInputFiles({
    name: "graph.json",
    mimeType: "application/json",
    buffer: Buffer.from(files["graph.json"]),
  });
  await compiled.waitFor();
  assert.equal(await page.locator('[aria-label="Graph actor Actor1"]').count(), 0);
  assert.deepEqual(errors, []);

  const mobile = await browser.newPage({ viewport: { width: 390, height: 900 } });
  await mobile.goto(`http://127.0.0.1:${port}`);
  await mobile.locator(".compiler-status.ready").waitFor();
  assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth), 390);
});
