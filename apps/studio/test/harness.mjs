import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname } from "node:path";
import { once } from "node:events";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright";

// STUDIO_PLAYGROUND_ROOT points the suite at another built Playground, such as a frozen copy.
const root = process.env.STUDIO_PLAYGROUND_ROOT
  ? pathToFileURL(`${process.env.STUDIO_PLAYGROUND_ROOT}/`)
  : new URL("../../../playground/", import.meta.url);
export const prefix = "/compiler/pr-previews/pr-5/";
export const key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const media = {
  ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".svg": "image/svg+xml", ".woff2": "font/woff2",
};

/** Serves the built Playground under a deploy prefix and launches Chromium. Call `close` when done. */
export async function startPlayground() {
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    const file = new URL(pathname.slice(prefix.length) || "index.html", root);
    if (!pathname.startsWith(prefix) || !file.href.startsWith(root.href)) return res.writeHead(404).end();
    try {
      res.writeHead(200, { "Content-Type": media[extname(file.pathname)] ?? "application/octet-stream" }).end(await readFile(file));
    } catch {
      res.writeHead(404).end();
    }
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const browser = await chromium.launch({ executablePath: process.env.STUDIO_CHROMIUM_PATH });
  return {
    browser,
    url: `http://127.0.0.1:${server.address().port}${prefix}`,
    async close() { await browser.close(); server.close(); },
  };
}

/** A fresh browser context on the Studio tab, with locators for the redesigned workspace. */
export async function openStudio({ browser, url }, { viewport = { width: 1440, height: 960 }, guide = false, init } = {}) {
  const page = await browser.newPage({ viewport });
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  if (init) await page.addInitScript(init);
  await page.goto(url);
  await page.waitForFunction(() => window.monaco?.editor.getEditors().length > 0);
  const studio = page.locator("#studio-host");
  const props = studio.locator(".properties");
  const toolbar = studio.getByRole("group", { name: "Selected item actions" });
  const picker = studio.getByRole("region", { name: "Add contract" });
  const status = studio.locator(".compiler-status");
  // The canvas refits with a short animation after an item is added; a click must wait for it to end.
  const settle = async () => {
    // Start from no sample: one left by an earlier call would match a view that has not begun to move.
    await page.evaluate(() => { window.__studioTransform = undefined; });
    await page.waitForFunction(() => {
      const viewport = document.getElementById("studio-host").shadowRoot.querySelector(".react-flow__viewport");
      const now = viewport?.style.transform;
      const stable = now !== undefined && window.__studioTransform === now;
      window.__studioTransform = now;
      return stable;
    }, undefined, { polling: 220 });
  };
  const session = {
    page, studio, props, toolbar, picker, errors, settle,
    node: (label) => studio.getByLabel(label, { exact: true }),
    tab: (name) => page.getByRole("tab", { name, exact: true }),
    drawer: (name) => studio.getByRole("tab", { name, exact: true }),
    compiled: () => studio.locator(".compiler-status.ready").waitFor(),
    status,
    async show() {
      await page.getByRole("tab", { name: "Studio", exact: true }).click();
      await studio.locator(".workspace").waitFor();
      const skip = studio.getByRole("region", { name: "First chain guide" }).getByRole("button", { name: "Skip" });
      if (!guide && await skip.count()) await skip.click();
    },
    /** Places an Explorer contract. `values` fills constructor fields by name; the rest stay pending. */
    async addContract(file, values = {}) {
      await studio.locator(".graph-actions").getByRole("button", { name: "Add contract" }).click();
      const options = await picker.getByLabel("Explorer contract").locator("option").evaluateAll((all) => all.map(({ value }) => value));
      await picker.getByLabel("Explorer contract").selectOption(options.find((option) => option.endsWith(file)));
      await picker.getByRole("button", { name: "Place contract" }).waitFor();
      for (const [name, value] of Object.entries(values)) await picker.getByLabel(name, { exact: true }).fill(value);
      await picker.getByRole("button", { name: "Place contract" }).click();
      await picker.waitFor({ state: "hidden" });
      await settle();
    },
    /** Loads an example. A long one opens on its first step; `fit` then shows the whole graph, as tests that reach across it need. */
    async example(title, { fit = true } = {}) {
      // Replacing a non-empty graph asks once; an empty one does not ask at all.
      const accept = (dialog) => dialog.accept();
      page.on("dialog", accept);
      await studio.locator("summary", { hasText: "Examples" }).click();
      await studio.locator("button.example").filter({ hasText: new RegExp(`^${title.replace(/[+]/g, "\\+")}`) }).click();
      await studio.locator(".notice", { hasText: `Loaded “${title}”` }).waitFor();
      page.off("dialog", accept);
      await studio.locator(".compiler-status.ready").waitFor();
      await settle();
      if (!fit) return;
      await studio.getByRole("button", { name: "Fit graph" }).click();
      await settle();
    },
    /** Selects an item by its name in the outline, which also brings it into view on the canvas. */
    async pick(name) {
      await studio.locator(".outline-item").filter({ hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\#]/g, "\\$&")}$`) }).click();
      await settle();
    },
    /** Selects a step and opens its simulation. */
    async simulate(label) {
      await session.pick(label);
      await toolbar.getByRole("button", { name: /^Simulate/ }).click();
      await props.getByRole("button", { name: "Run simulation" }).waitFor();
    },
    async run() {
      await props.getByRole("button", { name: "Run simulation" }).click();
      return (await props.locator(".simulation-outcome").innerText()).replace(/\s+/g, " ");
    },
    failures: () => props.locator(".simulation-check.is-fail, .simulation-check.is-unsupported"),
    editor: () => page.evaluate(() => {
      const editor = window.monaco.editor.getEditors()[0];
      return { text: editor.getValue(), line: editor.getPosition().lineNumber, canUndo: editor.getModel().canUndo() };
    }),
  };
  await session.show();
  return session;
}
