/**
 * Tag-free causal slot resolver (`layer: verify`): which ONE recorded exchange of a multi-step `kovo.diff` arm is the
 * arm's receipt, decided purely from wire facts the host recorded — the arm's exchanges in host commit order, each
 * exchange's decoded request (a GraphQL `query` sent by `POST` is a read), and the jar lineage that sent it
 * (`actorPersona`: every `kovo.users` entry, `kovo.user(id)` and `loginAs` generation `<id>#g<n>` is its own
 * host-custodied jar). No role tag, name, route or vocabulary is read.
 *
 * Pure and deterministic (no I/O, clock or state): the same recorded arm always resolves the same way. Every ambiguity
 * is a typed refusal, never a guess, because a wrong receipt in a settlement slot is a false positive:
 *   - `no_exchange`          — the arm sent nothing;
 *   - `mixed_jar_lineage`    — the arm spoke as two jars: whose receipt the slot holds would be a guess (another
 *                              user's preparation, re-read or restore request belongs in `setup` / `observe` / `afterEach`);
 *   - `ambiguous_writes`     — two state-changing requests, unless exactly one of them carried a host-minted sink handle
 *                              (an upload that plants it, then the publish step): that one is THE arm's write;
 *   - `ambiguous_reads`      — no write and more than one read.
 * Otherwise the arm resolves to that write or its one state-changing request, else its one request. Reads around that write
 * (preparation before it, a re-read after it) stay on the sealed ledger as unbound observations and fill no slot.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { type DecodableRequest, isReadOperationRequest } from './prove-request-targets.ts'
import { QUEUED_JOB_READS } from './prove-sdk-misuse-hints.ts'

/** The wire facts the resolver reads from each recorded exchange of an arm. */
export type CausalSlotExchange = DecodableRequest &
  Pick<RecordedProveExchange, 'actorPersona'> & {
    /** Host-attested from `usedHandles`: the request carried a minted sink handle. Absent = unattested, never a tiebreak. */
    readonly carriesSinkHandle?: boolean
  }

export type CausalSlotRefusal =
  | { readonly kind: 'no_exchange' }
  | { readonly kind: 'mixed_jar_lineage'; readonly jars: readonly string[] }
  | { readonly kind: 'ambiguous_writes'; readonly sent: number; readonly writes: number }
  | { readonly kind: 'ambiguous_reads'; readonly sent: number }

export type CausalSlotResolution<E extends CausalSlotExchange> =
  | { readonly kind: 'resolved'; readonly exchange: E }
  | { readonly kind: 'refused'; readonly refusal: CausalSlotRefusal }

const refused = <E extends CausalSlotExchange>(r: CausalSlotRefusal): CausalSlotResolution<E> => ({
  kind: 'refused',
  refusal: r,
})

/** Resolve an arm's exchanges (host commit order) to its one receipt, or a typed refusal (see the module doc). */
export function resolveCausalSlot<E extends CausalSlotExchange>(
  recorded: readonly E[],
): CausalSlotResolution<E> {
  if (recorded.length === 0) return refused({ kind: 'no_exchange' })
  const jars = [...new Set(recorded.map(e => e.actorPersona))]
  if (jars.length > 1) return refused({ kind: 'mixed_jar_lineage', jars })
  const writeAt = recorded.flatMap((e, i) => (isReadOperationRequest(e) ? [] : [i]))
  if (writeAt.length > 1) {
    const [carrier, ...others] = writeAt.filter(i => recorded[i]!.carriesSinkHandle === true)
    if (carrier !== undefined && others.length === 0)
      return { kind: 'resolved', exchange: recorded[carrier]! }
    return refused({ kind: 'ambiguous_writes', sent: recorded.length, writes: writeAt.length })
  }
  if (writeAt.length === 1) return { kind: 'resolved', exchange: recorded[writeAt[0]!]! }
  if (recorded.length > 1) return refused({ kind: 'ambiguous_reads', sent: recorded.length })
  return { kind: 'resolved', exchange: recorded[0]! }
}

/** Where the second request of a two-step flow (configure, then trigger) goes. */
const FOLLOW_UP_TRIGGER =
  "kovo.control('afterRead', () => trigger()) after the control and " +
  'kovo.probe(() => configure(), { after: () => trigger() })'

/** One user plants the sink nonce, another user's page renders it: the one block order that settles. */
export const CROSS_USER_STORED_BROWSER =
  'Cross-user stored browser execution: both users GET the clean page in kovo.setup, the writer sends the write that ' +
  "carries browserExecNonce in kovo.probe, and the viewer renders it in that probe's { observe }: " +
  'kovo.probe(() => writer.fetch(url, init), { observe: async () => { const page = await viewer.newPage(); ' +
  "await page.goto(url) } }) (optionally beside { witness: 'browser_exec' }). Never send browserExecNonce in kovo.setup"

/** The fix of every phase that wrote more than its one judged request. */
export const ONE_WRITE_PER_PHASE =
  'send one state-changing request per kovo.control / kovo.probe: move preparation into setup ' +
  '(kovo.setup(fn)) and post-write reads into { observe: () => user.fetch(url) }. ' +
  `Configure, then trigger: ${FOLLOW_UP_TRIGGER}. ` +
  "file_boundary upload, then extract: run each upload as a bare user.fetch in its own kovo.mint('fsSnapshot') " +
  'window, right before kovo.control(() => extract(okId)) and kovo.probe(() => extract(badId)); never put both ' +
  `uploads in kovo.setup. ${QUEUED_JOB_READS}`

/** The script-facing explanation of a refusal for the arm `label` (names the fix, never a role tag). */
export function causalSlotRefusalMessage(label: string, r: CausalSlotRefusal): string {
  switch (r.kind) {
    case 'no_exchange':
      return `${label} must await at least one request`
    case 'mixed_jar_lineage':
      return (
        `${label} sent requests as ${r.jars.join(' and ')}; an arm is one user's jar: move the other user's ` +
        'preparation into setup, its re-read into observe and its restore into an afterEach(fn) registered in setup. ' +
        CROSS_USER_STORED_BROWSER
      )
    case 'ambiguous_writes':
      return `${label} sent ${r.sent} requests (${r.writes} state-changing); ${ONE_WRITE_PER_PHASE}`
    case 'ambiguous_reads':
      return (
        `${label} sent ${r.sent} requests (0 state-changing); a phase is attributed to its one ` +
        'state-changing request, else its one request: move preparation into setup'
      )
    default:
      return assertNever(r)
  }
}
