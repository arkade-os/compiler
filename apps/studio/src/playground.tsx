import { Component, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import flowStyles from "@xyflow/react/dist/style.css?inline";
import studioStyles from "./studio.css?inline";
import { App, loadDraft } from "./App";
import type { ExplorerSources, StudioHost } from "./model";

/** Keeps a render failure from blanking Studio. The draft is saved before it renders, so nothing is lost. */
class Recover extends Component<{ children: ReactNode }, { failure?: string }> {
  state: { failure?: string } = {};
  static getDerivedStateFromError(error: unknown) {
    return { failure: error instanceof Error ? error.message : String(error) };
  }
  render() {
    if (this.state.failure === undefined) return this.props.children;
    return <div className="studio-crash" role="alert">
      <h2>Studio could not draw this graph</h2>
      <p>{this.state.failure}</p>
      <p>Your draft is still saved in this browser. Reload the page to try again.</p>
    </div>;
  }
}

export function mountStudio(container: HTMLElement, { compiler, openInEditor, revealSource, addSources, explorerSources }:
  Pick<StudioHost, "compiler" | "openInEditor" | "revealSource" | "addSources"> & { explorerSources(): ExplorerSources }) {
  // Read first: when this throws, the container is still free for the next attempt, and a shadow root attaches once.
  let explorer = explorerSources();
  const shadow = container.attachShadow({ mode: "open" });
  const styles = document.createElement("style");
  styles.textContent = [flowStyles, studioStyles].join("\n");
  const target = document.createElement("div");
  target.className = "studio-root";
  shadow.append(styles, target);
  const root = createRoot(target);
  const draft = loadDraft();
  let error: string | undefined;
  let request: { entry: string; revision: number } | undefined;

  function render() {
    const host: StudioHost = {
      compiler, explorer, openInEditor, revealSource,
      addSources(name, files) {
        const folder = addSources(name, files);
        explorer = explorerSources();
        render();
        return folder;
      },
    };
    root.render(<Recover><App host={host} compilerError={error} draft={draft} request={request} /></Recover>);
  }
  render();
  return {
    /** Opens the contract picker on an Explorer file, as "Open in Studio" does for the editor's file. */
    openSource(source: { entry: string }) {
      explorer = explorerSources();
      request = { entry: source.entry, revision: (request?.revision ?? 0) + 1 };
      render();
    },
    refreshExplorer() {
      const next = explorerSources();
      const filesChanged = Object.keys(explorer.files).length !== Object.keys(next.files).length ||
        Object.entries(next.files).some(([path, text]) => explorer.files[path] !== text);
      const entriesChanged = explorer.entries.length !== next.entries.length || explorer.entries.some((path, i) => path !== next.entries[i]);
      if (!filesChanged && !entriesChanged && explorer.entry === next.entry) return;
      // Keep the file map's identity when its content is unchanged, so nothing recompiles.
      explorer = filesChanged ? next : { ...next, files: explorer.files };
      render();
    },
    updateCompiler(next: StudioHost["compiler"], failure?: string) {
      compiler = next;
      error = failure;
      render();
    },
  };
}
