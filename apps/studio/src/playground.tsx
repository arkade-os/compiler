import { createRoot } from "react-dom/client";
import flowStyles from "@xyflow/react/dist/style.css?inline";
import studioStyles from "./studio.css?inline";
import embeddedStyles from "./embedded.css?inline";
import { App } from "./App";
import type { StudioCompilerSettings, StudioHost } from "./model";

export function mountStudio(container: HTMLElement, host: StudioHost) {
  const shadow = container.attachShadow({ mode: "open" });
  const styles = document.createElement("style");
  styles.textContent = [flowStyles, studioStyles, embeddedStyles].join("\n");
  const target = document.createElement("div");
  target.className = "studio-root";
  shadow.append(styles, target);
  const root = createRoot(target);
  function updateCompiler(compiler: StudioCompilerSettings | null, error?: string) {
    root.render(<App host={{ compiler, openInEditor: host.openInEditor }} compilerError={error} />);
  }
  updateCompiler(host.compiler);
  return { updateCompiler };
}
