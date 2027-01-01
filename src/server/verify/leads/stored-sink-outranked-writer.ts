/**
 * The stored browser executions Tier 1 refuses that Tier 2 may still review. In each, stored input ran as script in the
 * browser of another principal:
 *   - its writer is privileged, or has no declared privilege, and does not strictly outrank that viewer (a peer included):
 *     Tier 1 cannot tell an escaping defect from an intended markup editor, so its `xss_stored_privileged_writer` and
 *     `xss_stored_writer_undeclared` vetoes stand;
 *   - the silent twin is another page of the same origin (`clean_twin_not_same_page`): an uploaded file has its own URL, so
 *     no earlier visit to that URL exists. Whether one handler serves both is a question for the source.
 *
 * Pure and synchronous over one sealed capsule; it opens a review on a sealed execution and never settles a verdict.
 */
import { evaluateSnapshot } from '../replay/kis-evaluate-snapshot.ts'
import { configRankOrderOf } from '../replay/kis-config-roles.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  dominatesOnWire,
  isAnonymousKisFact,
  principalOf,
} from '../policy-corroboration/wire-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'

/**
 * Whether the host shows that the writer strictly outranks the viewer: such a writer publishes to its own audience (an
 * admin's announcement). The recorded wire decides first, then the configured ladder, which orders one tenant only. A
 * writer declared privileged beside a viewer of no known rank counts as higher, unless the wire ranks the viewer above.
 */
function writerOutranksViewer(
  s: KernelInputSnapshotV1,
  write: KisFact,
  view: KisFact,
  writer: RefusedWriter,
): boolean {
  // A visitor without an account is the audience of whatever such a writer publishes, and holds no rank to compare.
  if (isAnonymousKisFact(s, view)) return true
  if (dominatesOnWire(s, write.actorPersona, view)) return true
  const order = configRankOrderOf(s, write, view)
  switch (order) {
    case 'above':
      return !dominatesOnWire(s, view.actorPersona, write)
    case 'not_above':
      return false
    case 'other_tenant':
      // A principal of no known tenant is not shown to be of another one.
      return [write, view].some(f => principalOf(s, f).tenant === null)
    case 'undeclared':
      return writer === 'privileged' && !dominatesOnWire(s, view.actorPersona, write)
    default:
      return assertNever(order, 'ConfigRankOrder')
  }
}

/** The writers whose stored execution the kernel refuses for who they are, whatever ran. */
type RefusedWriter = 'privileged' | 'undeclared'

/** The recorded exchanges of one stored execution, by exchange id. */
export interface StoredExecutionRefs {
  readonly write: string
  /** The viewer's page load that ran the script. */
  readonly probe: string
  /** The viewer's earlier load of the same page, before the write: it ran nothing. */
  readonly control: string
}

type StoredWriteRequest = Extract<
  NonNullable<KernelInputSnapshotV1['causal']>,
  { readonly family: 'browser_exec'; readonly delivery: 'authorized_stored_write' }
>
type StoredWriter = Extract<
  StoredWriteRequest['sinkCustody']['execution'],
  { readonly kind: 'stored' }
>['writer']

/** One sealed stored round: its request, its writer's declared privilege, the write that planted the input and the view that ran it. */
export interface StoredRound {
  readonly request: StoredWriteRequest
  readonly writer: StoredWriter
  readonly write: KisFact
  readonly view: KisFact
}

/** `null`: the capsule seals no stored execution, or lacks one of its two exchanges. */
export function storedRoundOf({ causal, facts }: KernelInputSnapshotV1): StoredRound | null {
  if (causal?.family !== 'browser_exec' || causal.delivery !== 'authorized_stored_write')
    return null
  const { execution } = causal.sinkCustody
  if (execution.kind !== 'stored') return null
  const [write, view] = [causal.write, causal.probe].map(id => facts.find(f => f.exchangeId === id))
  return write === undefined || view === undefined
    ? null
    : { request: causal, writer: execution.writer, write, view }
}

/** What the unchanged kernel answers a round whose every other seal held: its silent twin is another page of the origin. */
const ONLY_THE_PAGE_DIFFERS =
  'causal causal_boundary_uncontrolled (browser_sink:clean_twin_not_same_page)'

/** The kernel judges the twin's page last, so this answer alone says that the execution and its silent twin are real. */
function isRefusedForPageAlone(
  s: KernelInputSnapshotV1,
  { request, view }: StoredRound,
  verdict: ReturnType<typeof evaluateSnapshot>,
): boolean {
  const control = s.facts.find(f => f.exchangeId === request.controlTwin)
  return (
    verdict?.reason === ONLY_THE_PAGE_DIFFERS &&
    control !== undefined &&
    control.origin === view.origin &&
    control.method === view.method
  )
}

/** Whether a fresh replay leaves the writer's privilege, the twin's page or both as the only defect of the round. */
function isAdmittedOnReplay(s: KernelInputSnapshotV1, round: StoredRound): boolean {
  const { request, writer, write, view } = round
  switch (writer) {
    case 'low':
    case 'anon':
      // Tier 1 settles such a writer itself: a round it confirms needs no review.
      return isRefusedForPageAlone(s, round, evaluateSnapshot(s))
    case 'privileged':
    case 'undeclared': {
      if (s.causal === undefined || writerOutranksViewer(s, write, view, writer)) return false
      // The veto runs before the clean-twin checks, so its code alone says nothing about them: this replay does.
      const execution = { kind: 'stored', writer: 'low' } as const
      const causal = { ...request, sinkCustody: { ...request.sinkCustody, execution } }
      const verdict = evaluateSnapshot({ ...s, causal })
      return verdict?.confirmed === true || isRefusedForPageAlone(s, round, verdict)
    }
    default:
      return assertNever(writer, 'StoredWriter')
  }
}

/**
 * Whether the broker attests that no account is bound to a view that names no persona. Without this, a signed-in viewer whose
 * handle went unrecorded would pass for the public; the kernel replay then requires that the view carried no credential.
 */
const isUnboundVisitor = ({ wireAuthCustody }: KisFact): boolean =>
  wireAuthCustody?.kind === 'projected' &&
  wireAuthCustody.custody.hostPersonaBinding.kind === 'unbound'

/**
 * The stored execution Tier 1 refuses for its writer's privilege, its clean twin's page or both (`null`: any other round):
 * the script ran in the browser of another principal, whom a privileged or undeclared writer does not outrank.
 */
export function crossPrincipalStoredExecutionOf(
  s: KernelInputSnapshotV1,
): StoredExecutionRefs | null {
  const round = storedRoundOf(s)
  if (round === null) return null
  const { request, writer, write, view } = round
  // Its own script in its own browser harms nobody, and an unrecorded writer or viewer may be the same one. A visitor
  // without an account is another principal than a `low` persona writer, never than an `anon` one. An `anon` writer has
  // no handle to record: the kernel itself attests that its write carried no credential.
  const [author, reader] = [write.actorPersona, view.actorPersona]
  if (reader === null && !(writer === 'low' && isUnboundVisitor(view))) return null
  if (author === reader || (author === null && writer !== 'anon')) return null
  return isAdmittedOnReplay(s, round)
    ? { write: request.write, probe: request.probe, control: request.controlTwin }
    : null
}

export const isCrossPrincipalStoredExecution = (s: KernelInputSnapshotV1): boolean =>
  crossPrincipalStoredExecutionOf(s) !== null
