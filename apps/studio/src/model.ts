import type { SourceBundle } from "@arkade-os/compiler";
import type { GraphIR } from "@arkade-os/compiler-ir";

export type Selection = { kind: "actor" | "sourceActor" | "transition" | "exit" | "destination"; id: string };
export type Primitive = "actor" | "transition" | "exit" | "asset" | "timelock" | "destination";

export interface StudioCompilerSettings {
  url: string;
  optimize: boolean;
}

export interface StudioHost {
  compiler: StudioCompilerSettings | null;
  explorer: SourceProjectInput;
  sourceActors: readonly SourceActor[];
  openInEditor(bundle: SourceBundle, graph?: GraphIR): void;
  revealSource(path: string): boolean;
  openSource(): void;
  openExplorer(): void;
  addSourceActor(actor: SourceActor): void;
}

export type SourceProjectInput = SourceBundle & { entries: string[]; availableEntries?: string[]; fromEditor?: boolean; explorer?: boolean };

export type SourceConstructorValue = string | boolean | SourceConstructorValue[] | { [key: string]: SourceConstructorValue };

export interface SourceActor {
  id: string;
  entry: string;
  contract: string;
  arguments: Record<string, SourceConstructorValue>;
  abi: string;
  parametersPending?: boolean;
}

export interface SourceOutputRoute {
  entry: string;
  contract: string;
  sats: string;
  arguments: Record<string, SourceConstructorValue>;
  actorId?: string;
}

export interface SourceActorRoute {
  sourceId: string;
  spend: string;
  route: SourceOutputRoute;
}

export const sourceActorNodeId = (id: string) => `source:${id}`;

export interface StudioIssue {
  severity: "error" | "warning";
  message: string;
  code?: string;
  path?: readonly (string | number)[];
  ids: readonly string[];
  file?: string;
  line?: number;
}
