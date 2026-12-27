/**
 * Tag-free causal slot resolver (`layer: verify`): which ONE recorded exchange of a multi-step `kovo.diff` arm is the
 * arm's receipt, decided purely from wire facts the host recorded — the arm's exchanges in host commit order, each
 * exchange's request method, and the jar lineage that sent it (`actorPersona`: every `kovo.users` entry, `kovo.user(id)`
 * and `loginAs` generation `<id>#g<n>` is its own host-custodied jar). No role tag, name, route or vocabulary is read.
 *
 * Pure and deterministic (no I/O, clock or state): the same recorded arm always resolves the same way. Every ambiguity
 * is a typed refusal, never a guess, because a wrong receipt in a settlement slot is a false positive:
 *   - `no_exchange`          — the arm sent nothing;
 *   - `mixed_jar_lineage`    — the arm spoke as two jars: whose receipt the slot holds would be a guess (another
 *                              user's preparation, re-read or restore request belongs in `setup` / `observe` / `afterEach`);
 *   - `ambiguous_writes`     — two state-changing requests: neither is causally THE arm's write;
 *   - `trailing_after_write` — a request followed the arm's one write: a revocation (logout) followed by a replay, or
 *                              a write followed by its re-read, makes the write's receipt not the arm's last word;
 *   - `ambiguous_reads`      — no write and more than one read.
 * Otherwise the arm resolves to its one state-changing request (preparation reads before it are allowed), else its one
 * request.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The wire facts the resolver reads from each recorded exchange of an arm. */
export type CausalSlotExchange = Pick<RecordedProveExchange, 'method' | 'actorPersona'>

export type CausalSlotRefusal =
  | { readonly kind: 'no_exchange' }
  | { readonly kind: 'mixed_jar_lineage'; readonly jars: readonly string[] }
  | { readonly kind: 'ambiguous_writes'; readonly sent: number; readonly writes: number }
  | { readonly kind: 'trailing_after_write'; readonly trailing: number }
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
  const writeAt = recorded.flatMap((e, i) => (isReplaySafeReadMethod(e.method) ? [] : [i]))
  if (writeAt.length > 1) {
    return refused({ kind: 'ambiguous_writes', sent: recorded.length, writes: writeAt.length })
  }
  if (writeAt.length === 1) {
    const at = writeAt[0]!
    const trailing = recorded.length - 1 - at
    if (trailing > 0) return refused({ kind: 'trailing_after_write', trailing })
    return { kind: 'resolved', exchange: recorded[at]! }
  }
  if (recorded.length > 1) return refused({ kind: 'ambiguous_reads', sent: recorded.length })
  return { kind: 'resolved', exchange: recorded[0]! }
}

/** Where the second request of a two-step flow (configure, then trigger) goes. */
const FOLLOW_UP_TRIGGER =
  "kovo.control('afterRead', () => trigger()) after the control and " +
  'kovo.probe(() => configure(), { after: () => trigger() })'

/** A write that only queues a job: where its create request and its polling reads go. */
export const QUEUED_JOB_READS =
  'Queued job: send any baseline read first (kovo.setup), return only the create POST response from kovo.control / ' +
  'kovo.probe (capture the job id there), and run every polling read inside { observe: () => poll(jobId) }; never ' +
  'poll inside control / probe, and never combine { observe } with { after }'

/** One user plants the sink nonce, another user's page renders it: the one block order that settles. */
export const CROSS_USER_STORED_BROWSER =
  'Cross-user stored browser execution: both users GET the clean page in kovo.setup, the writer sends the write that ' +
  'carries browserExecNonce in kovo.probe, and the viewer renders it in that probe\'s { observe }: ' +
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
    case 'trailing_after_write':
      return (
        `${label} sent ${r.trailing} request(s) after its state-changing request; the write must be the arm's last ` +
        'request: move the re-read into { observe: () => user.fetch(url) } (a replay after a revocation is its own ' +
        `arm), and a follow-up trigger into ${FOLLOW_UP_TRIGGER}. ${QUEUED_JOB_READS}`
      )
    case 'ambiguous_reads':
      return (
        `${label} sent ${r.sent} requests (0 state-changing); a phase is attributed to its one ` +
        'state-changing request, else its one request: move preparation into setup'
      )
    default:
      return assertNever(r)
  }
}
