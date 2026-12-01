import { outputRules, type OutputRule, type PathInfo, type StatementInfo } from "./inspect.ts";
import { definesPath, inputOffset, isGraphStep, type Step, type StepInput, type StudioDoc } from "./plan.ts";

export interface RouteRule { input: number; path: string; statement: StatementInfo; rule: OutputRule }

export interface RouteInfo {
  /**
   * `enforced`: a spent contract fixes the output's script. `planned`: the paths leave it open and
   * the plan chose a recipient. `unresolved`: nothing fixes it, or Studio cannot tell.
   */
  status: "enforced" | "planned" | "unresolved";
  rules: RouteRule[];
  /** The step defines its own paths, so the generated contract pins every routed output. */
  generated: boolean;
  /** A spent path uses instructions Studio does not classify. */
  unknown: boolean;
}

export type PathLookup = (input: StepInput) => PathInfo | undefined;

export function routeOf(doc: StudioDoc, step: Step, index: number, pathOf: PathLookup): RouteInfo {
  const routed = step.outputs[index]?.target !== undefined;
  if (isGraphStep(doc, step)) return { status: routed ? "enforced" : "unresolved", rules: [], generated: true, unknown: false };
  const paths = step.inputs.map((input) => (input.from.kind === "card" ? pathOf(input) : undefined));
  const rules = paths.flatMap((path, input) =>
    (path ? outputRules(path, input + inputOffset(step)).get(index) ?? [] : []).map((entry) => ({ input, path: path!.name, ...entry })));
  const unknown = paths.some((path) => path?.outputs === "unknown");
  const fixed = rules.some(({ rule }) => rule.subject === "script");
  return { status: fixed ? "enforced" : routed && !unknown ? "planned" : "unresolved", rules, generated: false, unknown };
}

/** Output indexes the spent paths constrain, so a new step can start with those slots. */
export function constrainedOutputs(path: PathInfo, activeInput: number): number {
  const indexes = [...outputRules(path, activeInput).keys()];
  return indexes.length ? Math.max(...indexes) + 1 : 0;
}

export function pathName(doc: StudioDoc, step: Step, input: StepInput): string | undefined {
  if (input.from.kind !== "card") return undefined;
  return definesPath(doc, input) ? step.name : input.path;
}
