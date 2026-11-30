import { Braces, ChevronDown, ChevronUp, CircleAlert, Clipboard, CodeXml, Download, Network } from "lucide-react";
import type { CompilerArtifact } from "@arkade-os/compiler";
import type { ArkProject, GraphIR } from "@arkade-os/compiler-ir";
import type { StudioIssue } from "./model";

export type DrawerTab = "source" | "artifact" | "graph" | "issues";

const tabs = [
  { key: "source", label: "Arkade source", icon: CodeXml },
  { key: "artifact", label: "Artifact JSON", icon: Braces },
  { key: "graph", label: "Graph IR", icon: Network },
  { key: "issues", label: "Diagnostics", icon: CircleAlert },
] as const;

interface Props {
  tab: DrawerTab;
  setTab: (tab: DrawerTab) => void;
  open: boolean;
  onToggle: () => void;
  graph: GraphIR;
  project: ArkProject | null;
  artifacts: Record<string, CompilerArtifact>;
  issues: readonly StudioIssue[];
  status: "compiling" | "ready" | "invalid" | "error";
  file?: string;
  onFile: (file: string) => void;
  onIssue: (issue: StudioIssue) => void;
  onCopy: (text: string) => void;
  onDownload: (name: string, text: string) => void;
}

const tokenPattern = /(\/\/.*$|"(?:\\.|[^"\\])*"|\b(?:pragma|arkade|import|contract|struct|function|tapscript|pubkey|signature|bytes(?:20|32)?|bool|int|let|require|new|checkSig|older|seconds|true|false)\b|\b(?:0x[\da-f]+|\d+)\b)/gi;

function Code({ value }: { value: string }) {
  return (
    <pre className="code-content" tabIndex={0}>
      <code>{value.trimEnd().split("\n").map((line, index) => (
        <span className="code-line" key={index}>
          <span className="line-number" aria-hidden="true">{index + 1}</span>
          <span>{line.split(tokenPattern).map((token, i) => {
            if (i % 2 === 0) return token;
            const type = token.startsWith("//") ? "comment" : token.startsWith('"') ? "string" : /^\d/.test(token) ? "number" : "keyword";
            return <span className={`syntax-${type}`} key={i}>{token}</span>;
          })}</span>
        </span>
      ))}</code>
    </pre>
  );
}

export function CodePanel({
  tab, setTab, open, onToggle, graph, project, artifacts, issues, status, file, onFile, onIssue, onCopy, onDownload,
}: Props) {
  const files = tab === "artifact" ? project?.entries ?? [] : Object.keys(project?.files ?? {});
  const selectedFile = files.includes(file ?? "") ? file! : files[0];
  const artifact = selectedFile ? artifacts[selectedFile] : undefined;
  const text = tab === "graph" ? JSON.stringify(graph, null, 2)
    : tab === "source" && selectedFile ? project?.files[selectedFile]
    : tab === "artifact" && artifact ? JSON.stringify(artifact, null, 2)
    : undefined;
  const filename = tab === "graph" ? "graph.json"
    : tab === "artifact" ? selectedFile?.replace(/\.ark$/, ".json")
    : selectedFile;
  return (
    <section className={`code-drawer ${open ? "" : "is-closed"}`} aria-label="Code and diagnostics">
      <div className="drawer-bar">
        <div className="drawer-tabs">
          {tabs.map(({ key, label, icon: Icon }) => (
            <button className={`drawer-tab ${tab === key && open ? "is-current" : ""}`} key={key} type="button"
              aria-pressed={tab === key && open} onClick={() => { setTab(key); if (!open) onToggle(); }}>
              <Icon size={15} /><span>{label}</span>
              {key === "issues" && issues.length > 0 && <span className="issue-count">{issues.length}</span>}
            </button>
          ))}
        </div>
        <button type="button" className="icon-button" aria-label={open ? "Collapse code panel" : "Expand code panel"} onClick={onToggle}>
          {open ? <ChevronDown size={17} /> : <ChevronUp size={17} />}
        </button>
      </div>
      {open && (tab === "issues" ? (
        <div className="diagnostic-list">
          {issues.length ? issues.map((issue, i) => (
            <button className={`diagnostic-item ${issue.severity}`} key={i} onClick={() => onIssue(issue)}>
              <CircleAlert size={16} />
              <span><strong>{issue.message}</strong><small>{[issue.code, issue.file, issue.line].filter(Boolean).join(" / ")}</small></span>
            </button>
          )) : <p className="drawer-empty">{status === "compiling" ? "Checking this graph…" : "No diagnostics in this revision."}</p>}
        </div>
      ) : (
        <>
          <div className="file-bar">
            {selectedFile && (tab === "source" || tab === "artifact") ? (
              <label className="file-select">
                <span className="sr-only">Source file</span>
                <select aria-label="Source file" value={selectedFile} onChange={(event) => onFile(event.target.value)}>
                  {files.map((name) => <option key={name} value={name}>{tab === "artifact" ? name.replace(/\.ark$/, ".json") : name}</option>)}
                </select>
              </label>
            ) : <span className="file-name">{filename ?? "Source preview"}</span>}
            <div className="file-actions">
              <button type="button" className="icon-button" aria-label="Copy code" title="Copy code" disabled={text === undefined}
                onClick={() => text !== undefined && onCopy(text)}><Clipboard size={15} /></button>
              <button type="button" className="icon-button" aria-label="Download current file" title="Download current file" disabled={!filename || text === undefined}
                onClick={() => filename && text !== undefined && onDownload(filename, text)}><Download size={15} /></button>
            </div>
          </div>
          {text !== undefined ? <Code value={text} /> : <p className="drawer-empty">{status === "compiling" ? "Compiling this graph…" : "Resolve the diagnostics to generate this file."}</p>}
        </>
      ))}
    </section>
  );
}
