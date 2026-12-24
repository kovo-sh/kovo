/**
 * DBOP M2 (`layer: verify`): the lab DB bracket legs of one prove hop, split out of the hop dispatcher
 * (`prove-host-dispatch.ts`). Before the wire, {@link brokerHopPreWindow} runs the hop's host pre-probe arms inside the
 * DB bracket's pre-window (the write bracket's `s0PreControl` / `s1PreProbe`; the read bracket runs the arms first,
 * then opens the round's lease, the broker's seq cursor and `sPre`). The moment a `probe` hop lands,
 * {@link sealDbBracketOnProbeArrival} reads the write bracket's `s2PostProbe` and the read bracket's `sPost` (seam edge
 * E8), so no later host send sits between the probe and its post-read. DB-BINDING S2: the owner-create span
 * (`prove-db-create-bracket.ts`) rides the same two legs: its pre read / a candidate probe's `sPreProbe` last before the
 * wire (the hop carries it as its `DbCreateProbeLeg`), its post-create reads / `sPostProbe` the moment the hop lands.
 * A fork-dialed hop runs its arms and opens no bracket (`snapshotPortOn`: the lab DB port reads the live DB only).
 * Never branches on a route, table or column.
 */
import { brokerControlFirstWriteArms } from './prove-control-first-arms.ts'
import {
  bracketDbCreatePreWindow,
  sealDbCreateBracketOnArrival,
  type DbCreateProbeLeg,
} from './prove-db-create-bracket.ts'
import { captureReadBracketPostSnapshot } from './prove-db-read-bracket.ts'
import {
  bracketDbRowPreWindow,
  captureRoundDbSnapshot,
  type DbWriteBracketOpening,
} from './prove-db-row-bracket.ts'
import type { HopDial, HopDialSource } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { hostControlFirstDispatch, hostPreProbeArmDispatch } from './prove-host-dispatch.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import { brokerPreProbeArms, type PreProbeHop } from './prove-pre-probe-arms.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** The hop's DB pre-window outcome: whether it opened the write bracket, and its owner-create span probe leg. */
export interface HopDbPreWindow {
  readonly write: DbWriteBracketOpening
  readonly createProbe: DbCreateProbeLeg
}

/**
 * The hop's host pre-probe legs: the round's pre-probe causal arms (on the round's jar; the anonymous ones on the
 * isolated `control` jar) and its CONTROL_FIRST write arms, run inside the DB bracket's pre-window when one opens on
 * this hop (DJ-DBDIFF G1: the bracket's own anonymous replay rides the control jar, its third-tenant peer the round's).
 */
export async function brokerHopPreWindow(
  core: ProveHostCore,
  state: RoundState,
  pre: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<HopDbPreWindow> {
  // Every arm rides the hop's own universe, never the one the round ledger points at when the arm is sent.
  const inherit: HopDialSource = { kind: 'inherit', dial }
  const arms = async (): Promise<void> => {
    await brokerPreProbeArms(
      core,
      state,
      pre,
      hostPreProbeArmDispatch(core, state, 'round', inherit),
    )
    await brokerControlFirstWriteArms(
      core,
      state,
      pre,
      hostControlFirstDispatch(core, state, inherit),
    )
  }
  const bracketArms = hostPreProbeArmDispatch(core, state, 'round', inherit)
  const write = await bracketDbRowPreWindow(
    core,
    state,
    pre,
    signal,
    arms,
    bracketArms,
    plant,
    dial,
  )
  // DB-BINDING S2: last before the wire (after every arm): the owner-create span's pre read or a candidate's `sPreProbe`.
  const createProbe = await bracketDbCreatePreWindow(core, state, pre, signal, plant, dial)
  return { write, createProbe }
}

/**
 * E8: a landed `probe` hop, or (P27-KU1) the untagged write that opened the round's write bracket on itself, seals the
 * open DB bracket's post-probe read at once (every other hop reads nothing).
 */
export async function sealDbBracketOnProbeArrival(
  core: ProveHostCore,
  state: RoundState,
  prepared: Pick<PreparedExchange, 'hopRole' | 'signal' | 'dbPreWindow'>,
  recorded: RecordedProveExchange,
): Promise<void> {
  const { write, createProbe } = prepared.dbPreWindow
  if (prepared.hopRole === 'probe' || write === 'opened_on_hop')
    await captureRoundDbSnapshot(core, state, 's2PostProbe', prepared.signal)
  const hop = { role: prepared.hopRole, leg: createProbe }
  await sealDbCreateBracketOnArrival(core, state, hop, prepared.signal, recorded)
  if (prepared.hopRole !== 'probe') return
  const sPost = await captureReadBracketPostSnapshot(core, state, recorded, prepared.signal)
  if (sPost !== null) core.onCounter?.('coding_prove.db_row_read.sPost.on_arrival')
}
