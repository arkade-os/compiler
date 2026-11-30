import { useState, type ComponentProps } from "react";
import { createRoot } from "react-dom/client";
import flowStyles from "@xyflow/react/dist/style.css?inline";
import studioStyles from "./studio.css?inline";
import { lowerGraphToArk, type GraphIR } from "@arkade-os/compiler-ir";
import { App, type WalkthroughStage } from "./App";
import { SourceProject } from "./SourceProject";
import type { SourceActor, SourceProjectInput, StudioHost } from "./model";
import { loadGraph } from "./workspace";

function sourceKey(files: SourceProjectInput["files"], entries = Object.keys(files)) {
  const dir = entries[0]?.slice(0, entries[0].lastIndexOf("/") + 1);
  if (dir === undefined || entries.some((path) => path.slice(0, path.lastIndexOf("/") + 1) !== dir)) return;
  // Recognize projects with Studio's original generated header.
  return JSON.stringify(entries.map((path) => [path.slice(dir.length), files[path].replace(/^pragma arkade \^0\.1\.0;\n\n?/, "")]).sort());
}

function savedGraphFor(key: string) {
  const { graph, firstRun, problem } = loadGraph();
  try {
    if (!firstRun && !problem && sourceKey(lowerGraphToArk(graph).files) === key) return graph;
  } catch { /* A saved draft may have unresolved diagnostics. */ }
}

function GraphDesigner({ visible, ...props }: ComponentProps<typeof App> & { visible: boolean }) {
  const [opened, setOpened] = useState(visible);
  if (visible && !opened) setOpened(true);
  return visible || opened ? <div className="studio-root" hidden={!visible}><App {...props} /></div> : null;
}

export function mountStudio(container: HTMLElement, { compiler, openInEditor, revealSource, explorerSources }:
  Pick<StudioHost, "compiler" | "openInEditor" | "revealSource"> & { explorerSources(): SourceProjectInput }) {
  const shadow = container.attachShadow({ mode: "open" });
  const styles = document.createElement("style");
  styles.textContent = [flowStyles, studioStyles].join("\n");
  const target = document.createElement("div");
  target.className = "studio-root";
  shadow.append(styles, target);
  const root = createRoot(target);
  let explorer = explorerSources();
  let sourceActors: SourceActor[] = [];
  let source: SourceProjectInput | null | undefined;
  let draft = loadGraph();
  let walkthrough: WalkthroughStage = draft.firstRun ? "active" : undefined;
  let error: string | undefined;
  let revision = 0;
  let sourceRevision = 0;
  const graphSources = new Map<string, GraphIR>();
  function setSource(project?: SourceProjectInput | null) {
    sourceRevision++;
    const key = project && !project.explorer && sourceKey(project.files, project.entries);
    const existing = key && (graphSources.get(key) ?? savedGraphFor(key));
    if (existing) {
      draft = { graph: existing };
      walkthrough = undefined;
      revision++;
      source = undefined;
    } else {
      source = project;
    }
    render();
  }
  function refreshExplorer() {
    const next = explorerSources();
    const filesChanged = Object.keys(explorer.files).length !== Object.keys(next.files).length ||
      Object.entries(next.files).some(([path, text]) => explorer.files[path] !== text);
    const entriesChanged = explorer.entries.length !== next.entries.length || explorer.entries.some((path, i) => path !== next.entries[i]);
    if (!filesChanged && !entriesChanged && explorer.entry === next.entry) return;
    explorer = filesChanged ? next : { ...next, files: explorer.files };
    if (source?.fromEditor && (filesChanged || entriesChanged)) {
      source = { ...source, files: explorer.files, availableEntries: explorer.entries,
        entry: explorer.entries.includes(source.entry) ? source.entry : explorer.entry };
    }
    render();
  }
  function addSourceActor(actor: SourceActor) {
    const exists = sourceActors.some(({ id }) => id === actor.id);
    sourceActors = exists ? sourceActors.map((item) => item.id === actor.id ? actor : item) : [...sourceActors, actor];
    render();
  }
  function setWalkthrough(stage: WalkthroughStage) {
    if (walkthrough === stage) return;
    walkthrough = stage;
    render();
  }
  function render() {
    const host: StudioHost = {
      compiler,
      explorer,
      sourceActors,
      revealSource,
      openSource: () => setSource(null),
      openExplorer: () => { refreshExplorer(); setSource(explorer); },
      addSourceActor,
      openInEditor(bundle, graph) {
        const key = graph && sourceKey(bundle.files);
        if (graph && key) graphSources.set(key, graph);
        openInEditor(bundle);
      },
    };
    root.render(<>
      <GraphDesigner key={revision} visible={source === undefined} host={host} compilerError={error} draft={draft}
        walkthrough={walkthrough} setWalkthrough={setWalkthrough} />
      {source !== undefined && <SourceProject key={sourceRevision} project={source} host={host} compilerError={error}
        open={setSource} close={() => setSource()} openWalkthrough={() => {
          walkthrough ??= "intro";
          setSource();
        }} />}
    </>);
  }
  render();
  return {
    openSource: setSource,
    refreshExplorer,
    updateCompiler(next: StudioHost["compiler"], failure?: string) {
      compiler = next;
      error = failure;
      render();
    },
  };
}
