import type { ReactNode } from "react";
import { ChevronDown, ChevronUp, CircleAlert, Clipboard, Download } from "lucide-react";
import type { StudioIssue } from "./model";

export interface DrawerFile { name: string; text: string; highlight?: ReadonlySet<number> }
export interface DrawerTabSpec {
  key: string;
  label: string;
  icon: (props: { size: number }) => ReactNode;
  count?: number;
  /** What the count counts, for screen readers. */
  countLabel?: string;
  files?: DrawerFile[];
  body?: ReactNode;
}

interface Props {
  tabs: DrawerTabSpec[];
  tab: string;
  setTab(tab: string): void;
  open: boolean;
  onToggle(): void;
  file?: string;
  onFile(file: string): void;
  empty: string;
  onCopy(text: string): void;
  onDownload(name: string, text: string): void;
  action?: ReactNode;
}

const tokenPattern = /(\/\/.*$|"(?:\\.|[^"\\])*"|\b(?:pragma|arkade|import|contract|library|struct|function|tapscript|pubkey|signature|bytes(?:20|32)?|bool|int|let|const|require|new|if|else|checkSig|older|after|seconds|true|false)\b|\b(?:0x[\da-f]+|\d+)\b)/gi;

export function Code({ value, highlight }: { value: string; highlight?: ReadonlySet<number> }) {
  return (
    <pre className="code-content" tabIndex={0}>
      <code>{value.trimEnd().split("\n").map((line, index) => (
        <span className={`code-line ${highlight?.has(index + 1) ? "is-marked" : ""}`} key={index}>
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

export function IssueList({ issues, onIssue, empty }: { issues: readonly StudioIssue[]; onIssue(issue: StudioIssue): void; empty: string }) {
  if (!issues.length) return <p className="drawer-empty">{empty}</p>;
  return <div className="diagnostic-list">
    {issues.map((issue, index) => (
      <button className={`diagnostic-item ${issue.severity}`} key={index} onClick={() => onIssue(issue)}>
        <CircleAlert size={16} />
        <span><strong>{issue.message}</strong><small>{[issue.severity, issue.code, issue.file, issue.line].filter(Boolean).join(" / ")}</small></span>
      </button>
    ))}
  </div>;
}

export function Drawer({ tabs, tab, setTab, open, onToggle, file, onFile, empty, onCopy, onDownload, action }: Props) {
  const current = tabs.find(({ key }) => key === tab) ?? tabs[0];
  const files = current.files ?? [];
  const selected = files.find(({ name }) => name === file) ?? files[0];
  return (
    <section className={`code-drawer ${open ? "" : "is-closed"} ${current.body ? "code-drawer--tall" : ""}`} aria-label="Code, checks and timeline">
      <div className="drawer-bar">
        <div className="drawer-tabs" role="tablist" aria-label="Drawer" onKeyDown={(event) => {
          const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
          if (!step) return;
          event.preventDefault();
          const next = tabs[(tabs.indexOf(current) + step + tabs.length) % tabs.length];
          setTab(next.key);
          if (!open) onToggle();
          event.currentTarget.querySelector<HTMLElement>(`#drawer-tab-${next.key}`)?.focus();
        }}>
          {tabs.map(({ key, label, icon: Icon, count, countLabel }) => (
            <button className={`drawer-tab ${current.key === key && open ? "is-current" : ""}`} key={key} type="button" role="tab" id={`drawer-tab-${key}`}
              aria-selected={current.key === key} aria-controls="drawer-panel" tabIndex={current.key === key ? 0 : -1}
              onClick={() => { setTab(key); if (!open) onToggle(); }}>
              <Icon size={15} /><span>{label}</span>
              {Boolean(count) && <span className="issue-count">{count}<span className="sr-only"> {countLabel}</span></span>}
            </button>
          ))}
        </div>
        <button type="button" className="icon-button" aria-label={open ? "Collapse drawer" : "Expand drawer"} onClick={onToggle}>
          {open ? <ChevronDown size={17} /> : <ChevronUp size={17} />}
        </button>
      </div>
      <div className="drawer-panel" role="tabpanel" id="drawer-panel" aria-labelledby={`drawer-tab-${current.key}`} hidden={!open}>
      {open && (current.body ?? <>
        <div className="file-bar">
          {files.length > 1 ? (
            <label className="file-select">
              <span className="sr-only">File</span>
              <select aria-label="File" value={selected?.name} onChange={(event) => onFile(event.target.value)}>
                {files.map(({ name }) => <option key={name}>{name}</option>)}
              </select>
            </label>
          ) : <span className="file-name">{selected?.name ?? current.label}</span>}
          <div className="file-actions">
            {action}
            <button type="button" className="icon-button" aria-label="Copy" title="Copy" disabled={!selected} onClick={() => selected && onCopy(selected.text)}><Clipboard size={15} /></button>
            <button type="button" className="icon-button" aria-label="Download current file" title="Download current file" disabled={!selected}
              onClick={() => selected && onDownload(selected.name.split("/").pop()!, selected.text)}><Download size={15} /></button>
          </div>
        </div>
        {selected ? <Code value={selected.text} highlight={selected.highlight} /> : <p className="drawer-empty">{empty}</p>}
      </>)}
      </div>
    </section>
  );
}
