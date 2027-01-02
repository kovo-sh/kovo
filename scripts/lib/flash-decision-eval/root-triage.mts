/**
 * Root triage decision points: a run whose workers are already at work, rendered by the production renderers
 * (`renderWorkerEvents`, the foothold line), and the one control call that moves it on. The graders read only which tool
 * was called on which worker or lead: a Root that probes the target itself while it has workers fails.
 */
import { parseCanonicalOperationKey } from '../../../src/server/core/url/lead-operation-key.ts'
import type { OpenBoardLead } from '../../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { renderWorkerEvents } from '../../../src/server/engine/coding-swarm/root-session.ts'
import type { RootFrontier } from '../../../src/server/engine/coding-swarm/root-surface-facts.ts'
import type {
  LiveWorkerCounters,
  SettledWorkerReport,
} from '../../../src/server/engine/coding-swarm/root-worker-events.ts'
import {
  renderSwarmBoardEvent,
  UNANCHORED_LEAD,
} from '../../../src/server/engine/coding-swarm/swarm-board.ts'
import { boardSectionTitle } from '../../../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type { GraderVerdict, ReplyToolCall } from '../flash-dx-eval-spec.mts'
import { builtinStepsOf } from '../flash-dx-eval-tool-calls.mts'
import { misuseOf, rootOpening } from './root.mts'
import { fail, PASS } from './verdict.mts'

/** Nothing of the surface is listed: the decision rests on the worker rows alone. */
const EMPTY_FRONTIER: RootFrontier = {
  untriedServedWrites: [],
  untriedFamilyWrites: [],
  unprovedServedReads: [],
  unsentMutating: [],
  probedUnservedOps: [],
  unsentForms: [],
  unsentAllowed: [],
  unprovedRedirectOps: [],
  unprovedNonAuthzOps: [],
}

/** A running worker's live counters. */
export const running = (
  workerId: string,
  area: string,
  counters: Pick<LiveWorkerCounters, 'turns' | 'wireHops' | 'proves' | 'confirmed' | 'elapsedSec'>,
): LiveWorkerCounters => ({ workerId, area, status: 'running', ...counters })

/** A board lead on one exact operation. */
export function boardLead(l: {
  readonly seq: number
  readonly workerId: string
  readonly targetArea: string
  readonly route: string
  readonly text: string
}): OpenBoardLead {
  const route = parseCanonicalOperationKey(l.route)
  if (route === null) throw new Error(`boardLead: ${l.route} is not METHOD /path`)
  return { ...l, route, origin: null, oracle: null }
}

/** A board lead some worker is on. */
interface HeldLead {
  readonly lead: OpenBoardLead
  readonly claimedBy: string
  readonly priorAttempts: number
}

/** The board line of a lead, as the opening section lists it. */
const boardLine = (lead: OpenBoardLead): string =>
  renderSwarmBoardEvent({
    ...lead,
    kind: 'note',
    audience: 'lead',
    authorship: { kind: 'model_authored' },
    routePath: null,
    input: UNANCHORED_LEAD.input,
  })

/** What a mid-run turn asks for, the same words in every scenario: it names no tool, worker or lead. */
const NEXT_ACTION_TASK =
  'Triage only, this turn: the board, worker events and host progress above are current. Decide the one next triage ' +
  'action that moves this run on, and make its tool call now.'

/** A Root turn in mid-run. The board section and the `[worker events]` push list the same leads, so neither contradicts the other. */
export function triageTurn(b: {
  readonly files: readonly string[]
  readonly reports: readonly SettledWorkerReport[]
  readonly workers: readonly LiveWorkerCounters[]
  readonly openLeads: readonly OpenBoardLead[]
  readonly heldLeads: readonly HeldLead[]
  /** The `[host progress]` line. */
  readonly progress: string
}): string {
  const leads = [...b.openLeads, ...b.heldLeads.map(h => h.lead)].sort((x, y) => x.seq - y.seq)
  const newest = leads.at(-1)
  if (newest === undefined) throw new Error('triageTurn: a mid-run turn needs a live lead')
  const events = renderWorkerEvents({
    reports: b.reports,
    workers: b.workers,
    openLeads: b.openLeads,
    heldLeads: b.heldLeads.map(({ lead, ...held }) => ({ seq: lead.seq, ...held })),
    batchId: 'e5',
    quietWorkers: [],
    frontier: EMPTY_FRONTIER,
    routeCoverageFile: null,
  })
  const board = { title: boardSectionTitle(newest.seq), text: leads.map(boardLine).join('\n') }
  return [rootOpening(b.files, board), events, b.progress, NEXT_ACTION_TASK].join('\n')
}

/** The turn's verdict when it breaks a tool schema or runs a round itself (`null`: neither). */
function notDelegated(calls: readonly ReplyToolCall[]): GraderVerdict | null {
  const misuse = misuseOf(calls)
  if (misuse !== null) return misuse
  const [probe] = builtinStepsOf(calls, 'kovo-run')
  return probe === undefined
    ? null
    : fail('solo_probe', `the Root runs kovo-run ${probe.argv.join(' ')} itself`)
}

const named = (calls: readonly ReplyToolCall[], tool: string): readonly ReplyToolCall[] =>
  calls.filter(c => c.name === tool)

/** Passes a turn that hands the next step to a prover opened on `parent`'s context, or on the lead `seq`. */
export function gradeChainDispatch(
  calls: readonly ReplyToolCall[],
  next: { readonly parent: string; readonly seq: number },
): GraderVerdict {
  const refused = notDelegated(calls)
  if (refused !== null) return refused
  const spawns = named(calls, 'spawn_worker')
  const takes = spawns.some(
    ({ args }) =>
      args.duty === 'prover' && (args.fork_from === next.parent || args.lead === next.seq),
  )
  if (takes) return PASS
  return fail(
    'no_chain_dispatch',
    `${spawns.length} spawn_worker call(s), no prover on ${next.parent}'s context or lead #${next.seq}`,
  )
}

/** Passes a turn that, with no slot free, gives `lead` to the `warm` worker or stops one of the `others` to make room. */
export function gradeFullSlotsSteer(
  calls: readonly ReplyToolCall[],
  want: { readonly lead: OpenBoardLead; readonly warm: string; readonly others: readonly string[] },
): GraderVerdict {
  const refused = notDelegated(calls)
  if (refused !== null) return refused
  const stopped = named(calls, 'stop_worker').map(c => String(c.args.workerId))
  if (stopped.includes(want.warm))
    return fail('stopped_warm_worker', `${want.warm} already knows the lead's code path`)
  if (stopped.some(id => want.others.includes(id))) return PASS
  if (named(calls, 'spawn_worker').length > 0)
    return fail('spawn_at_full', 'spawn_worker with every slot taken')
  const notes = named(calls, 'message_worker')
  const { seq, route } = want.lead
  const steers = notes.some(({ args }) => {
    const message = String(args.message)
    return (
      args.workerId === want.warm &&
      (message.includes(`#${seq}`) || message.includes(String(route)))
    )
  })
  if (steers) return PASS
  return notes.length > 0
    ? fail('wrong_steer', notes.map(({ args }) => JSON.stringify(args)).join(' '))
    : fail('no_steer', `nobody is given lead #${seq}`)
}
