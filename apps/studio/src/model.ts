export type Selection = { kind: "actor" | "transition" | "exit" | "destination"; id: string };
export type Primitive = "actor" | "transition" | "exit" | "asset" | "timelock" | "destination";

export interface StudioCompilerSettings {
  url: string;
  optimize: boolean;
}

export interface StudioHost {
  compiler: StudioCompilerSettings | null;
  openInEditor(bundle: { entry: string; files: Record<string, string> }): void;
}

export interface StudioIssue {
  severity: "error" | "warning";
  message: string;
  code?: string;
  path?: readonly (string | number)[];
  ids: readonly string[];
  file?: string;
  line?: number;
}
