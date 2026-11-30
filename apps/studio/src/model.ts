import type { SourceBundle } from "@arkade-os/compiler";
import type { GraphIR } from "@arkade-os/compiler-ir";

export type Selection = { kind: "actor" | "transition" | "exit" | "destination"; id: string };
export type Primitive = "actor" | "transition" | "exit" | "asset" | "timelock" | "destination";

export interface StudioCompilerSettings {
  url: string;
  optimize: boolean;
}

export interface StudioHost {
  compiler: StudioCompilerSettings | null;
  openInEditor(bundle: SourceBundle, graph?: GraphIR): void;
  openSource(): void;
}

export type SourceProjectInput = SourceBundle & { entries: string[] };

export interface StudioIssue {
  severity: "error" | "warning";
  message: string;
  code?: string;
  path?: readonly (string | number)[];
  ids: readonly string[];
  file?: string;
  line?: number;
}
