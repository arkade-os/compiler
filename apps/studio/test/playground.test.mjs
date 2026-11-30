import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname } from "node:path";
import { once } from "node:events";
import { test } from "node:test";
import { chromium } from "playwright";

const root = new URL("../../../playground/", import.meta.url);
const prefix = "/compiler/pr-previews/pr-5/";
const media = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".svg": "image/svg+xml", ".woff2": "font/woff2",
};

test("Playground Studio shares the compiler and hands sources to the existing editor", { timeout: 75_000 }, async (t) => {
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
  await once(server, "listening");
  const browser = await chromium.launch({ executablePath: process.env.STUDIO_CHROMIUM_PATH });
  t.after(async () => {
    await browser.close();
    server.close();
  });
  const url = `http://127.0.0.1:${server.address().port}${prefix}?compiler=master`;
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  const unexpected = [];
  page.on("pageerror", (error) => unexpected.push(error.message));
  await page.goto(url);
  await page.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  const userEdit = "// source edit stays open across tabs";
  await page.evaluate((line) => {
    const editor = window.monaco.editor.getEditors()[0];
    editor.setValue(`${editor.getValue()}\n${line}\n`);
  }, userEdit);

  const sourceTab = page.getByRole("tab", { name: "Source editor" });
  const studioTab = page.getByRole("tab", { name: "Studio" });
  const studio = page.locator("#studio-host");
  const compileReady = studio.locator(".compiler-status.ready");
  const artifact = studio.locator(".code-content");
  await studioTab.click();
  await compileReady.waitFor();
  assert.equal(await sourceTab.getAttribute("aria-selected"), "false");
  assert.equal(await studio.locator("iframe").count(), 0);
  assert.equal(await page.evaluate(() => location.pathname), prefix);
  assert.ok(await page.locator('header img[alt="Arkade"]').evaluate((img) => img.complete && img.naturalWidth > 0));
  if (process.env.PLAYGROUND_SCREENSHOT_PATH) await page.screenshot({ path: process.env.PLAYGROUND_SCREENSHOT_PATH });

  const escrow = studio.getByLabel("Graph actor Escrow", { exact: true });
  const position = await escrow.boundingBox();
  assert.ok(position);
  const [x, y] = [position.x + 70, position.y + 25];
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + 36, y + 10, { steps: 12 });
  await page.mouse.up();
  const moved = (await escrow.boundingBox()).x;
  assert.ok(moved > position.x + 30);

  await studio.getByRole("button", { name: "Artifact JSON", exact: true }).click();
  assert.match(await artifact.textContent(), /"optimize": true/);
  await page.locator("#optimize-toggle").uncheck();
  await page.waitForFunction(() => document.getElementById("studio-host").shadowRoot
    .querySelector(".code-content")?.textContent.includes('"optimize": false'));
  await compileReady.waitFor();
  assert.match(await artifact.textContent(), /"optimize": false/);
  await sourceTab.click();
  assert.match(await page.evaluate(() => window.monaco.editor.getEditors()[0].getValue()), /source edit stays open/);
  await studioTab.click();
  await compileReady.waitFor();
  assert.ok(Math.abs((await escrow.boundingBox()).x - moved) < 1);
  assert.equal(await studio.getByRole("button", { name: "Artifact JSON", exact: true }).getAttribute("aria-pressed"), "true");
  await studio.locator('[aria-label="Graph actor OrderBook"]').click();
  await page.waitForFunction(() => document.getElementById("studio-host").shadowRoot
    .querySelector(".code-content")?.textContent.includes('"contractName": "OrderBook"'));
  const expectedCodeHash = /"codeHash": "(sha256:[0-9a-f]+)"/.exec(await artifact.textContent())?.[1];
  assert.ok(expectedCodeHash);
  await studio.getByRole("button", { name: "Open in source editor", exact: true }).click();
  assert.match(await page.locator("#current-file").textContent(), /(?:^|\/)OrderBook\.ark$/);
  assert.equal(await sourceTab.getAttribute("aria-selected"), "true");
  const output = await page.waitForFunction(() => {
    const editor = window.monaco.editor.getEditors().find((item) => item.getContainerDomNode().id === "json-output");
    return editor?.getValue().includes('"contractName": "OrderBook"') && JSON.parse(editor.getValue());
  });
  assert.equal((await output.jsonValue()).codeHash, expectedCodeHash);
  assert.deepEqual(unexpected, []);

  const mobile = await browser.newPage({ viewport: { width: 390, height: 848 } });
  await mobile.goto(`${url}&view=studio`);
  await mobile.locator("#studio-host .compiler-status.ready").waitFor();
  assert.equal(await mobile.locator(".playground-header").evaluate((header) => header.scrollWidth), 390);
  assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth), 390);
});
