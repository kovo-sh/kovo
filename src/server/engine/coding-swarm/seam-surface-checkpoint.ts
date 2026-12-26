/**
 * The durable form of the run's one surface ledger: ONE `meta`-lane row of the run's `FrontierStore`, written when the
 * bridge closes and read back when a run resumes. A re-opened (`budget_paused`) run finds its own row; `--resume-run`
 * copies the prior run's row into the new run's store first (`copySurfaceCheckpoint`).
 *
 * The body is untrusted on read: any malformed field, or an operation whose key its own parts do not mint again, refuses
 * the whole checkpoint (`invalid`), so a resumed run starts from an empty ledger rather than a half-read one.
 */
import { z } from 'zod'
import {
  templateIdentityOf,
  type OperationIdentity,
} from '../../core/coverage/operation-identity.ts'
import type {
  ObservedMountFact,
  ProofSettlementState,
  RunSurfaceSnapshot,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { ObligationOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from './seam-contracts.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { FrontierStore, type FrontierStoreOptions } from '../../storage/repos/frontier-store.ts'

const CHECKPOINT_LANE = 'meta'
const CHECKPOINT_ITEM_KEY = 'surface-checkpoint'

const text = z.string().min(1)
const phase = z.enum(['live', 'resumed', 'prior_run'])
const answerSchema = z.strictObject({
  phase,
  exchangeId: text,
  persona: z.string(),
  authenticated: z.boolean(),
  status: z.number().int(),
  locationTemplate: z.string().nullable(),
  workerId: z.string(),
  roundId: z.string(),
})
const settlementSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('kernel_judged'),
    outcome: z.enum(['confirmed', 'enforced_control', 'not_applicable', 'kernel_open']),
  }),
  z.strictObject({
    kind: z.literal('unjudged'),
    gap: z.enum(['host_unarmed', 'transient_error', 'blocked_missing_prereq']),
  }),
])

/** The recorded outcome a settlement state stands for: an `open` round was judged and left open, or never judged. */
function outcomeOfSettlement(s: ProofSettlementState): ObligationOutcome {
  switch (s.kind) {
    case 'kernel_judged':
      return s.outcome === 'kernel_open' ? 'open' : s.outcome
    case 'unjudged':
      return s.gap === 'host_unarmed' ? 'open' : s.gap
    default:
      return assertNever(s, 'ProofSettlementState')
  }
}

const proofSchema = z
  .strictObject({
    phase,
    oracle: text,
    persona: z.string(),
    outcome: z.enum([
      'confirmed',
      'enforced_control',
      'not_applicable',
      'blocked_missing_prereq',
      'transient_error',
      'open',
    ]),
    settlement: settlementSchema,
    reasonCode: z.string().nullable(),
    receiptId: text.nullable(),
    attempts: z.number().int().positive(),
  })
  // A confirmation without its host receipt would settle work no kernel confirmed.
  .refine(p => (p.outcome === 'confirmed') === (p.receiptId !== null))
  .refine(p => outcomeOfSettlement(p.settlement) === p.outcome)
const checkpointSchema = z.strictObject({
  version: z.literal(3),
  operations: z.array(
    z.strictObject({
      origin: text,
      /** `METHOD /template[?dispatch][#protocol-op]`. */
      op: text,
      sources: z.array(z.enum(['declared_spec', 'served_spec', 'wire_index', 'source_attested'])),
      answers: z.array(answerSchema),
      proofs: z.array(proofSchema),
    }),
  ),
  mounts: z.array(
    z.strictObject({
      kind: z.enum(['served_spec', 'root_redirect', 'auth_path']),
      origin: text,
      path: z.string().startsWith('/'),
    }),
  ),
})

/** What a checkpoint holds: every recorded fact but the concrete paths (a resumed run probes its own). */
export type SurfaceCheckpointV3 = z.infer<typeof checkpointSchema>

/** A checkpoint read back: its facts as the ledger takes them (`RunSurfaceLedger.restore`). */
export type RestorableSurface = Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>

export type SurfaceCheckpointRead =
  /** The run wrote none: it never closed a swarm session, or it predates checkpoints. */
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'loaded'; readonly surface: RestorableSurface }

export function surfaceCheckpointOf(s: RestorableSurface): SurfaceCheckpointV3 {
  return {
    version: 3,
    operations: s.operations.map(({ identity, sources, answers, proofs }) => ({
      origin: identity.origin,
      op: identity.operation.key,
      sources: [...sources],
      answers: [...answers],
      proofs: [...proofs],
    })),
    mounts: [...s.mounts],
  }
}

/** The identity `origin` + `op` name; `null` unless they are already in canonical form. */
function identityOf(origin: string, op: string): OperationIdentity | null {
  const at = op.indexOf(' ')
  const out = templateIdentityOf({ origin, method: op.slice(0, at), path: op.slice(at + 1) })
  if (out.kind === 'rejected') return null
  const { identity } = out
  return identity.origin === origin && identity.operation.key === op ? identity : null
}

const canonicalOriginOf = (raw: string): CanonicalOrigin | null => {
  const origin = toCanonicalOrigin(raw)
  return origin === raw ? origin : null
}

/** Parse an untrusted (`JSON.parse`d) checkpoint body. */
export function parseSurfaceCheckpoint(
  body: unknown,
): Exclude<SurfaceCheckpointRead, { readonly kind: 'absent' }> {
  const parsed = checkpointSchema.safeParse(body)
  if (!parsed.success) {
    const [issue] = parsed.error.issues
    return { kind: 'invalid', reason: `${issue?.path.join('.') ?? ''}: ${issue?.code ?? ''}` }
  }
  const operations: SurfaceOperationRecord[] = []
  for (const { origin, op, ...facts } of parsed.data.operations) {
    const identity = identityOf(origin, op)
    if (identity === null) return { kind: 'invalid', reason: 'operation_not_canonical' }
    operations.push({ identity, ...facts, liveExemplar: null })
  }
  if (new Set(operations.map(o => o.identity.key)).size !== operations.length)
    return { kind: 'invalid', reason: 'operation_repeated' }
  const mounts: ObservedMountFact[] = []
  for (const m of parsed.data.mounts) {
    const origin = canonicalOriginOf(m.origin)
    if (origin === null) return { kind: 'invalid', reason: 'mount_origin_not_canonical' }
    mounts.push({ ...m, origin })
  }
  return { kind: 'loaded', surface: { operations, mounts } }
}

function withStore<T>(options: FrontierStoreOptions, use: (store: FrontierStore) => T): T {
  const store = new FrontierStore(options)
  try {
    return use(store)
  } finally {
    store.close()
  }
}

/** (Over)write the run's checkpoint row in one transaction. */
export function writeSurfaceCheckpoint(
  options: FrontierStoreOptions,
  surface: RestorableSurface,
): void {
  withStore(options, store =>
    store.put({
      itemKey: CHECKPOINT_ITEM_KEY,
      lane: CHECKPOINT_LANE,
      origin: '',
      classSig: CHECKPOINT_ITEM_KEY,
      status: 'saved',
      tieKey: CHECKPOINT_ITEM_KEY,
      features: {},
      payload: surfaceCheckpointOf(surface),
      attempts: 0,
    }),
  )
}

export function readSurfaceCheckpoint(options: FrontierStoreOptions): SurfaceCheckpointRead {
  const row = withStore(options, store => store.get(CHECKPOINT_ITEM_KEY))
  if (row === undefined) return { kind: 'absent' }
  return row.lane === CHECKPOINT_LANE
    ? parseSurfaceCheckpoint(row.payload)
    : { kind: 'invalid', reason: 'wrong_lane' }
}

/** `surface` as another run's: every answer and verdict in it is `prior_run` to the run that starts from it. */
export const asPriorRun = ({ operations, mounts }: RestorableSurface): RestorableSurface => ({
  operations: operations.map(o => ({
    ...o,
    answers: o.answers.map(a => ({ ...a, phase: 'prior_run' as const })),
    proofs: o.proofs.map(p => ({ ...p, phase: 'prior_run' as const })),
  })),
  mounts,
})

/**
 * Copy a prior run's checkpoint into a new run's store. A new run that already holds one keeps it (`kept`): it has facts
 * of its own, and a second copy must not replace them.
 */
export function copySurfaceCheckpoint(
  from: FrontierStoreOptions,
  to: FrontierStoreOptions,
): SurfaceCheckpointRead | { readonly kind: 'kept' } {
  const prior = readSurfaceCheckpoint(from)
  if (prior.kind !== 'loaded') return prior
  if (readSurfaceCheckpoint(to).kind !== 'absent') return { kind: 'kept' }
  const surface = asPriorRun(prior.surface)
  writeSurfaceCheckpoint(to, surface)
  return { kind: 'loaded', surface }
}
