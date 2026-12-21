import type { SourceBundle } from "@arkade-os/compiler";

export type Selection =
  | { kind: "card" | "step" | "funding" | "recipient"; id: string }
  | { kind: "path"; id: string; path: string }
  | { kind: "output"; id: string; index: number };

export interface StudioCompilerSettings {
  url: string;
  optimize: boolean;
}

/** The Playground Explorer's files, with the editor's current file as `entry`. */
export type ExplorerSources = SourceBundle & { entries: string[] };

export interface StudioHost {
  compiler: StudioCompilerSettings | null;
  explorer: ExplorerSources;
  openInEditor(bundle: SourceBundle): void;
  /** Adds files to an Explorer project without leaving Studio; returns the folder they live in. */
  addSources(name: string, files: Record<string, string>): string;
  revealSource(path: string, line?: number): boolean;
}

export interface StudioIssue {
  severity: "error" | "warning" | "info";
  message: string;
  code?: string;
  path?: readonly (string | number)[];
  ids: readonly string[];
  file?: string;
  line?: number;
}

export const sameSelection = (a: Selection | null, b: Selection | null) => JSON.stringify(a) === JSON.stringify(b);
