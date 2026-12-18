import { decodeNum } from "./bytes.ts";
import {
  batchFlows, cardOf, confirmationOf, expiryOf, finalizationOf, fundingOf, graphDefinitionOf, isExpired, isOnchain, misplaced, onchainStep, producerOf, spendersOf, stamp, stepTitle, sweptOf,
  type ContractCard, type Expiry, type Scenario, type Step, type StepInput, type StudioDoc,
} from "./plan.ts";
import { relativeLock, type World } from "./simulate.ts";

export interface Wait {
  /** What the item waits for. */
  what: string;
  /** Where the wait starts. */
  since: string;
  /** Which clock governs it. */
  clock: string;
  progress?: string;
}

export interface TimelineEvent {
  id: string;
  lane: "bitcoin" | "arkade";
  title: string;
  /** `upcoming`: something that will happen on a clock, not an item waiting to be run. */
  status: "done" | "ready" | "blocked" | "upcoming";
  /** `observed`: a snapshot. `simulated`: the mock chain or scenario. `estimated`: derived from the block-interval assumption. */
  basis: "observed" | "simulated" | "estimated";
  detail: string;
  waits: Wait[];
  /** Gates that have passed, kept so a ready item still shows what it depended on. */
  cleared: Wait[];
  target: { kind: "step" | "funding" | "card"; id: string };
  /** `mines`: confirming this in the scenario mines one mock block first. */
  action?: { kind: "run" | "start-exit" | "sweep"; id: string; label: string; mines?: boolean };
}

const blockClock = "Bitcoin block height";
const sweepOf = ({ height }: { height?: number }) => (height === undefined ? "the sweep its snapshot reports" : `the sweep at height ${height}`);
// A fixed timestamp reads as a date when it can be one.
const moment = (seconds: bigint | number) => (seconds < 100_000_000_000n ? `${stamp(Number(seconds))} (${seconds})` : String(seconds));

/** Advances the mock chain. Each block also moves wall time by the block-interval assumption. */
export function advanceBlocks(scenario: Scenario, blocks: number) {
  scenario.height += blocks;
  scenario.now += blocks * scenario.blockSeconds;
  scenario.tipTime = scenario.now;
}

export function publish(scenario: Scenario, cardId: string) {
  advanceBlocks(scenario, 1);
  scenario.published[cardId] = { height: scenario.height, time: scenario.tipTime };
}

/** `title`: how the interface names a contract card; engine callers get its label, definition or compiled name. */
export function timelineOf(doc: StudioDoc, world: World, title?: (card: ContractCard) => string): TimelineEvent[] {
  const { scenario } = doc;
  const named = title ?? ((card: ContractCard) => card.label ?? graphDefinitionOf(doc, card)?.name ?? world.definitions(card)?.artifact.contractName ?? "an unfunded contract");
  const events: TimelineEvent[] = [];
  const done = (step: Step) => scenario.executed[step.id];
  const coinWaits = (step: Step, { from }: StepInput): Wait[] => {
    const waits: Wait[] = [];
    const produced = from.kind === "card" ? producerOf(doc, from.id) : undefined;
    if (produced && !done(produced.step)) {
      const creator = stepTitle(doc, produced.step);
      waits.push({ what: `${creator} to create this input`, since: `output ${produced.index} of ${creator}`, clock: "transaction dependency" });
    }
    const rival = spendersOf(doc, from).find((consumer) => consumer.step.id !== step.id && done(consumer.step));
    if (rival) waits.push({ what: "nothing: this input is already spent", since: `${stepTitle(doc, rival.step)} at height ${done(rival.step).height}`, clock: "transaction dependency" });
    const source = fundingOf(doc, from);
    if (source?.state === "spent" || (source?.state === "unrolled" && step.scope !== "exit")) {
      waits.push({ what: `nothing: its snapshot reports this input as ${source.state === "spent" ? "spent" : "unrolled onto Bitcoin"}`, since: "the snapshot", clock: "transaction dependency" });
    }
    const reason = misplaced(doc, step, { from, witness: {} });
    if (reason) waits.push({ what: "nothing: this step cannot spend this input", since: reason, clock: "transaction dependency" });
    const mined = source?.kind === "bitcoin" ? source.confirmedAt ?? 0 : 0;
    if (mined > scenario.height && (step.scope !== "batch" || scenario.confirmations === 0)) {
      waits.push({ what: "the funding transaction to be mined", since: `height ${mined}`, clock: blockClock, progress: `height ${scenario.height} of ${mined}` });
    }
    return waits;
  };

  for (const funding of doc.funding) {
    if (funding.kind === "bitcoin") {
      const mined = funding.confirmedAt ?? scenario.height;
      const confirmations = Math.max(0, scenario.height - mined + 1);
      events.push({
        id: funding.id, lane: "bitcoin", title: `Funding: ${funding.label}`, status: confirmations > 0 ? "done" : "blocked", cleared: [],
        basis: funding.origin === "snapshot" ? "observed" : "simulated", target: { kind: "funding", id: funding.id },
        detail: `${confirmations > 0 ? `Mined at height ${mined}. ${confirmations} confirmation(s) at height ${scenario.height}.` : `Mines at height ${mined}.`}${
          funding.origin === "snapshot" ? " Heights are the mock chain's: Studio places an observed output at the scenario's tip." : ""}`,
        waits: confirmations > 0 ? [] : [{ what: "the funding transaction to be mined", since: `height ${mined}`, clock: blockClock, progress: `height ${scenario.height} of ${mined}` }],
      });
    } else {
      const expiry = expiryOf(doc, { kind: "funding", id: funding.id })!;
      const spender = spendersOf(doc, { kind: "funding", id: funding.id }).find((consumer) => done(consumer.step));
      const swept = sweptOf(doc, funding.id);
      events.push({
        id: funding.id, lane: "arkade", title: `Virtual output: ${funding.label}`, status: "done", waits: [], cleared: [],
        basis: funding.origin === "snapshot" ? "observed" : "simulated", target: { kind: "funding", id: funding.id },
        detail: funding.state === "spent" ? "Spent already, as its snapshot reports. Nothing can spend it again."
          : spender ? `Spent by ${stepTitle(doc, spender.step)} at height ${done(spender.step).height}.`
            : funding.state === "unrolled" ? "Unrolled onto Bitcoin, as its snapshot reports. No offchain Arkade transaction can spend it."
              : swept ? `Swept${swept.height === undefined ? ", as its snapshot reports" : ` at height ${swept.height}`}. Only a renewal can recover it.`
                : isExpired(expiry, scenario.now) ? `Expired ${stamp(expiry.at)}. Only a renewal can still recover it.`
                  : `Available now. Its batch expires ${stamp(expiry.at)}.`,
      });
    }
  }

  for (const step of doc.steps) {
    const executed = done(step);
    const waits = step.inputs.flatMap((input) => coinWaits(step, input));
    const cleared: Wait[] = [];
    // Bitcoin confirms an onchain transaction; an offchain one executes once the operator cosigns it.
    const offchain = step.scope === "arkade" && !onchainStep(doc, step);
    const flows = batchFlows(doc, step);
    // A batch that boards starts from a Bitcoin UTXO, so it sits with Bitcoin; any other batch starts from virtual outputs.
    const lane: TimelineEvent["lane"] = offchain || (step.scope === "batch" && !flows.includes("boarding")) ? "arkade" : "bitcoin";
    const name = stepTitle(doc, step);
    let title = `${name}: operator-enforced spend${offchain ? "" : ", onchain"}`;
    let detail = `The operator evaluates each spent path and cosigns.${offchain ? "" : " Bitcoin then confirms the transaction."}`;
    let basis: TimelineEvent["basis"] = "simulated";
    let action: TimelineEvent["action"] = offchain ? { kind: "run", id: step.id, label: "Run in scenario" }
      : { kind: "run", id: step.id, label: "Confirm in scenario (mines 1 block)", mines: true };

    if (step.scope === "batch") {
      const made = [flows.includes("boarding") ? "spends the Bitcoin UTXO" : "", flows.includes("collaborative exit") ? "pays the onchain output" : "",
        step.outputs.some(({ onchain }) => !onchain) ? "creates the virtual outputs in its batch" : ""].filter(Boolean);
      title = `${name}: ${flows.join(" and ") || "batch"} in a new batch`;
      detail = `A registration proof names what the step gives up and what it expects. The operator evaluates each spent path, then the commitment transaction ${new Intl.ListFormat("en").format(made)}.${
        step.inputs.some((input) => finalizationOf(doc, input) === "forfeit") ? " A forfeit gives each virtual output it spends to the operator once that transaction confirms." : ""}`;
      for (const { from } of step.inputs) {
        const funding = fundingOf(doc, from);
        const mined = !isOnchain(doc, from) ? undefined : funding ? funding.confirmedAt ?? scenario.height : confirmationOf(doc, from)?.height;
        if (mined === undefined) continue;
        const confirmations = Math.max(0, scenario.height - mined + 1);
        (confirmations < scenario.confirmations ? waits : cleared).push({
          what: `${scenario.confirmations} confirmation(s) of the ${funding ? "funding transaction" : "output"} (scenario assumption)`, since: `mined at height ${mined}`,
          clock: blockClock, progress: `${Math.min(confirmations, scenario.confirmations)} of ${scenario.confirmations}`,
        });
      }
    }
    if (step.scope === "exit") {
      title = `${name}: ${step.inputs.every(({ from }) => isOnchain(doc, from)) ? "Bitcoin-enforced spend" : "Bitcoin exit"}`;
      detail = "Bitcoin-enforced. No operator signature, no packet or asset introspection.";
      for (const input of step.inputs) {
        if (input.from.kind !== "card") continue;
        const card = cardOf(doc, input.from.id);
        const leaf = world.pathOf(step, input)?.leaves[0];
        const resolver = card && world.resolver(card);
        const published = confirmationOf(doc, input.from);
        const onchain = isOnchain(doc, input.from);
        const batch = expiryOf(doc, input.from)?.batch;
        const swept = batch === undefined ? undefined : sweptOf(doc, batch);
        if (swept) waits.push({ what: "nothing: the operator swept this output's batch", since: sweepOf(swept), clock: "transaction dependency" });
        // An onchain output has nothing to publish: it waits only for whatever creates or mines it.
        if (!published && !onchain) {
          if (!waits.length) action = { kind: "start-exit", id: input.from.id, label: "Start exit (mines 1 block)", mines: true };
          waits.push({ what: "the output to be published onchain", since: "Start exit broadcasts the presigned transactions down to this output", clock: "your action" });
        }
        let lock: ReturnType<typeof relativeLock>;
        try { lock = leaf?.csv && resolver ? relativeLock(decodeNum((resolver.item(leaf.csv) as { push: Uint8Array }).push)) : undefined; } catch { lock = undefined; }
        if (!lock || lock.amount === 0) continue;
        const seconds = lock.kind === "seconds";
        const elapsed = published ? (seconds ? scenario.tipTime - published.time : scenario.height - published.height) : 0;
        const pending = !published || elapsed < lock.amount;
        const blocksLeft = Math.ceil((lock.amount - elapsed) / (seconds ? scenario.blockSeconds : 1));
        if (pending) basis = "estimated";
        (pending ? waits : cleared).push({
          what: seconds ? `${lock.amount} s of median time past (exit delay${leaf?.csv === "<OPERATOR_EXIT_DELAY>" ? ", set by the operator" : ""})` : `${lock.amount} block(s)`,
          since: published ? `confirmation of the output at height ${published.height}` : onchain ? "confirmation of the output" : "confirmation of the output, once published",
          clock: seconds ? "Bitcoin median time past (BIP68 relative lock, 512 s units)" : "Bitcoin block height (BIP68 relative lock)",
          progress: `${Math.min(elapsed, lock.amount)} of ${lock.amount} ${seconds ? "s" : "blocks"}${pending && published ? `, about ${blocksLeft} more block(s) at ${scenario.blockSeconds} s each` : ""}`,
        });
      }
    } else {
      const batch = step.scope === "batch";
      if (!scenario.operatorAvailable) {
        waits.push({ what: flows.includes("boarding") ? "the operator, to include the output in a batch" : "the operator's signature", since: "the operator became unavailable", clock: "operator availability (scenario setting)" });
      }
      for (const input of step.inputs) {
        const expiry = expiryOf(doc, input.from);
        // The operator still accepts an expired or swept output into a new batch, but not in an offchain spend.
        const swept = expiry && sweptOf(doc, expiry.batch);
        if (swept && !batch) {
          waits.push({ what: "a renewal: the operator swept this input's batch", since: sweepOf(swept), clock: "transaction dependency" });
        } else if (expiry && !batch && isExpired(expiry, scenario.now)) {
          waits.push({ what: "a renewal: this input's batch has expired", since: `batch expiry at ${stamp(expiry.at)}`, clock: "the operator's clock" });
        }
        if (input.from.kind !== "card") continue;
        const card = cardOf(doc, input.from.id);
        const resolver = card && world.resolver(card);
        for (const gate of (expiry ? world.pathOf(step, input)?.expiryGates ?? [] : [])) {
          let window: bigint | undefined;
          try { window = resolver && decodeNum((resolver.item(gate) as { push: Uint8Array }).push); } catch { window = undefined; }
          if (window === undefined) continue;
          const opens = BigInt(expiry!.at) - window;
          (BigInt(scenario.now) < opens ? waits : cleared).push({
            what: `the operator's clock to reach ${stamp(Number(opens))}, ${window} s before the batch expiry`, since: `batch expiry at ${stamp(expiry!.at)}`,
            clock: "the operator's clock (checkTime)", progress: BigInt(scenario.now) < opens ? `${opens - BigInt(scenario.now)} s remaining` : "open",
          });
        }
        for (const gate of world.pathOf(step, input)?.timeGates ?? []) {
          let at: bigint | undefined;
          try { at = resolver && decodeNum((resolver.item(gate) as { push: Uint8Array }).push); } catch { at = undefined; }
          if (at === undefined || BigInt(scenario.now) >= at) continue;
          waits.push({
            what: `the operator's clock to reach ${moment(at)}, set by ${gate.replaceAll(/[<>]/g, "")}`, since: "a fixed Unix timestamp",
            clock: "the operator's clock (checkTime)", progress: `${at - BigInt(scenario.now)} s remaining`,
          });
        }
      }
      if (typeof step.notBefore === "number" && scenario.now < step.notBefore) {
        waits.push({ what: `the operator's clock to reach ${moment(step.notBefore)}`, since: "a fixed Unix timestamp", clock: "the operator's clock (checkTime)", progress: `${step.notBefore - scenario.now} s remaining` });
      }
    }

    events.push({
      id: step.id, lane, title, basis: executed ? "simulated" : basis, target: { kind: "step", id: step.id },
      status: executed ? "done" : waits.length ? "blocked" : "ready",
      detail: executed ? `${offchain ? "Ran" : "Confirmed"} at height ${executed.height}, ${stamp(executed.time)}.` : detail,
      waits: executed ? [] : waits, cleared,
      action: executed ? undefined : action.kind === "start-exit" ? action : waits.length ? undefined : action,
    });
    step.outputs.forEach(({ target, onchain }, index) => {
      // An output on the other lane from its batch gets an entry of its own there.
      const across = onchain ? "bitcoin" : "arkade";
      if (step.scope !== "batch" || across === lane || (!onchain && target?.kind !== "card")) return;
      events.push({
        id: `${step.id}:${target?.kind === "card" ? target.id : `out${index}`}`, lane: across, basis: "simulated", target: target?.kind === "card" ? { kind: "card", id: target.id } : { kind: "step", id: step.id },
        title: onchain ? "Onchain output paid by a collaborative exit" : flows.length === 1 ? "Virtual output created by boarding" : "Virtual output created in the new batch",
        status: executed ? "done" : "blocked", cleared: [],
        detail: !executed ? "Exists once the commitment transaction confirms."
          : `${onchain ? "Paid on Bitcoin" : "Available for offchain spends"} since the commitment transaction confirmed at height ${executed.height}.`,
        waits: executed ? [] : [{ what: `${name} to confirm`, since: "the commitment transaction", clock: blockClock }],
      });
    });
  }
  // One entry per batch that still holds an output nobody has spent in the scenario.
  const spent = (kind: "card" | "funding", id: string) => spendersOf(doc, { kind, id }).some(({ step }) => done(step));
  const batches = new Map<string, { expiry: Expiry; target: TimelineEvent["target"] }>();
  const hold = (kind: "card" | "funding", id: string) => {
    const expiry = expiryOf(doc, { kind, id });
    if (expiry && !spent(kind, id) && !batches.has(expiry.batch)) batches.set(expiry.batch, { expiry, target: { kind, id } });
  };
  for (const funding of doc.funding) if (!doc.cards.some((card) => card.funding === funding.id)) hold("funding", funding.id);
  for (const card of doc.cards) {
    const produced = producerOf(doc, card.id);
    if (!produced || done(produced.step)) hold("card", card.id);
  }
  for (const [batch, { expiry, target }] of batches) {
    const step = doc.steps.find(({ id }) => id === batch);
    const holder = target.kind === "card" ? cardOf(doc, target.id) : undefined;
    const funded = doc.funding.find(({ id }) => id === batch)?.label;
    // The batch is named after an output it still holds; a step's batch also says which step started it.
    const label = funded ?? (step ? `${holder ? named(holder) : stepTitle(doc, step)} (batch of ${stepTitle(doc, step)})` : holder ? named(holder) : "an unfunded contract");
    const swept = sweptOf(doc, batch);
    const expired = isExpired(expiry, scenario.now) || Boolean(swept);
    events.push({
      id: `expiry:${batch}`, lane: "arkade", title: `Batch expiry: ${label}`, target, cleared: [], status: expired ? "done" : "upcoming",
      basis: expiry.basis === "set" ? "simulated" : "estimated",
      detail: expired ? `${isExpired(expiry, scenario.now) ? `Expired ${stamp(expiry.at)}` : "Swept, as its snapshot reports"}. The operator rejects offchain spends of its outputs; a renewal can still recover them.`
        : `Expires ${stamp(expiry.at)}${expiry.basis === "assumed" ? ", one batch lifetime after the scenario's start (assumption)" : ""}. Renew before then, or the operator can sweep it.`,
      waits: expired ? [] : [{ what: "the batch to expire", since: `its expiry at ${stamp(expiry.at)}`, clock: "Unix time, as the operator's clock reads it", progress: `${expiry.at - scenario.now} s remaining` }],
    });
    if (!expired) continue;
    events.push({
      id: `sweep:${batch}`, lane: "bitcoin", title: `Sweep: ${label}`, target, cleared: [], basis: "simulated", status: swept ? "done" : "ready", waits: [],
      detail: swept ? `Swept${swept.height === undefined ? ", as its snapshot reports" : ` at height ${swept.height}`}. Its outputs can no longer exit unilaterally.`
        : "The operator can spend the expired batch output and take back its bitcoin.",
      action: swept ? undefined : { kind: "sweep", id: batch, label: "Sweep in scenario (mines 1 block)", mines: true },
    });
  }
  return events;
}
