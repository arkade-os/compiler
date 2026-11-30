import { useState, type ComponentProps } from "react";
import { createRoot } from "react-dom/client";
import flowStyles from "@xyflow/react/dist/style.css?inline";
import studioStyles from "./studio.css?inline";
import { lowerGraphToArk, type GraphIR } from "@arkade-os/compiler-ir";
import { App } from "./App";
import { SourceProject } from "./SourceProject";
import type { SourceProjectInput, StudioHost } from "./model";
import { loadGraph } from "./workspace";

function sourceKey(files: SourceProjectInput["files"], entries = Object.keys(files)) {
  const dir = entries[0]?.slice(0, entries[0].lastIndexOf("/") + 1);
  if (dir === undefined || entries.some((path) => path.slice(0, path.lastIndexOf("/") + 1) !== dir)) return;
  return JSON.stringify(entries.map((path) => [path.slice(dir.length), files[path]]).sort());
}

function savedGraphFor(key: string) {
  const { graph, problem } = loadGraph();
  try {
    if (!problem && sourceKey(lowerGraphToArk(graph).files) === key) return graph;
  } catch { /* A saved draft may have unresolved diagnostics. */ }
}

function GraphDesigner({ visible, ...props }: ComponentProps<typeof App> & { visible: boolean }) {
  const [opened, setOpened] = useState(visible);
  if (visible && !opened) setOpened(true);
  return visible || opened ? <div className="studio-root" hidden={!visible}><App {...props} /></div> : null;
}

export function mountStudio(container: HTMLElement, { compiler, openInEditor }: Omit<StudioHost, "openSource">) {
  const shadow = container.attachShadow({ mode: "open" });
  const styles = document.createElement("style");
  styles.textContent = [flowStyles, studioStyles].join("\n");
  const target = document.createElement("div");
  target.className = "studio-root";
  shadow.append(styles, target);
  const root = createRoot(target);
  let source: SourceProjectInput | null | undefined;
  let error: string | undefined;
  let revision = 0;
  let restore: GraphIR | undefined;
  const graphSources = new Map<string, GraphIR>();
  function setSource(project?: SourceProjectInput | null) {
    const key = project && sourceKey(project.files, project.entries);
    const existing = key && (graphSources.get(key) ?? savedGraphFor(key));
    if (existing) {
      restore = existing;
      revision++;
      source = undefined;
    } else {
      source = project;
    }
    render();
  }
  function render() {
    const host: StudioHost = {
      compiler,
      openSource: () => setSource(null),
      openInEditor(bundle, graph) {
        const key = graph && sourceKey(bundle.files);
        if (graph && key) graphSources.set(key, graph);
        openInEditor(bundle);
      },
    };
    root.render(<>
      <GraphDesigner key={revision} visible={source === undefined} host={host} compilerError={error} initialGraph={restore} />
      {source !== undefined && <SourceProject project={source} host={host} open={setSource} close={() => setSource()} />}
    </>);
  }
  render();
  return {
    openSource: setSource,
    updateCompiler(next: StudioHost["compiler"], failure?: string) {
      compiler = next;
      error = failure;
      render();
    },
  };
}
