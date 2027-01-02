/**
 * The durable form of the run's one surface ledger: ONE `meta`-lane row of the run's `FrontierStore`, written when the
 * bridge closes and read back when a run resumes. A re-opened (`budget_paused`) run finds its own row; `--resume-run`
 * copies the prior run's row into the new run's store first (`copySurfaceCheckpoint`).
 *
 * The body is untrusted on read: any malformed field, or an operation whose key its own parts do not mint again, refuses
 * the whole checkpoint (`invalid`), so a resumed run starts from an empty ledger rather than a half-read one.
 */
import { existsSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import {
  sourceIdentityOf,
  undeclaredActionOf,
  type OperationIdentity,
} from '../../core/coverage/operation-identity.ts'
import {
  issuedCredentialOf,
  surfaceOutcomeOf,
  type CredentialBearing,
  type ObservedMountFact,
  type RunSurfaceSnapshot,
  type SurfaceOperationRecord,
  type ProofSettlementState,
} from '../../core/coverage/surface-ledger-types.ts'
import { s0EpochOf } from '../../core/ids/state-plane.ts'
import type { ObligationOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { wasSent } from './method-sibling-frontier.ts'
import { schemaParamNameOf } from '../../protocol/param-name.ts'
import { PARAM_DECLARATION_SOURCES, PARAM_PLANES } from '../../protocol/param-name-types.ts'
import { declaredNamesReader, undeclaredSentCountOf } from './param-frontier.ts'
import { assertNever } from './seam-contracts.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import { testedInputsOf } from './unproved-operations.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { decodeOptionalRow, sqlText, type RowCodec } from '../../storage/repos/decode-row.ts'
import { FrontierStore, type FrontierStoreOptions } from '../../storage/repos/frontier-store.ts'
import { FRONTIER_ITEMS_TABLE } from '../../storage/schema-control-plane.ts'

const CHECKPOINT_LANE = 'meta'
const CHECKPOINT_ITEM_KEY = 'surface-checkpoint'

const text = z.string().min(1)
const phase = z.enum(['live', 'resumed', 'prior_run'])
/** A row saved before it named its served-id parameters attests none. */
const wireObservedServedIdParams = z.array(text).readonly().default([])
/** A row saved before it named the object's owners attests none. */
const attestedOwners = z.array(text).readonly().default([])
/** A row saved before it named the undeclared action its request sent holds none. */
const undeclaredAction = text.optional()
const relation = z.enum(['same_origin', 'cross_origin'])
const redirectReading = z.strictObject({
  relation,
  effect: z.enum(['sign_in_bounce', 'session_cookie_issued', 'none']),
})
/** A row saved before it named a stored cookie: its `none` may hide one, and is never read as one. */
const legacyRedirectReading = z
  .strictObject({ relation, bounce: z.enum(['sign_in', 'none']) })
  .transform(({ relation, bounce }) => ({
    relation,
    effect: bounce === 'sign_in' ? ('sign_in_bounce' as const) : ('none' as const),
  }))
const issuance = z.enum(['cookie', 'non_cookie', 'both'])
const credentialBearing = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('none') }),
  z.strictObject({ kind: z.literal('issued'), carrier: issuance }),
  z.strictObject({ kind: z.literal('issuing_exchange'), exchangeId: text }),
])
const anonymousCarriers = z
  .discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('bare') }),
    z.strictObject({ kind: z.literal('presented'), carrierNames: z.array(text).min(1).readonly() }),
  ])
  .optional()
const legacyAnswerFields = {
  phase,
  exchangeId: text,
  persona: z.string(),
  authenticated: z.boolean(),
  status: z.number().int(),
  locationTemplate: z.string().nullable(),
  locationCarriesValue: z.literal(true).optional(),
  /** A row saved before it named what its redirect points at holds none. */
  redirectTarget: z.union([redirectReading, legacyRedirectReading]).optional(),
  /** A row saved before it named what it has to do with a credential holds none (`liftCredential`). */
  credentialBearing: credentialBearing.optional(),
  /** How an older row named the credential it issued: read, never written. */
  credentialIssued: issuance.optional(),
  /** A row saved before it named what signed its request in holds none. */
  requestAuth: z.enum(['cookie_only', 'non_cookie', 'mixed', 'anonymous']).optional(),
  /** A row saved before it named what a signed-out request presented holds none, and is never read as a bare one. */
  anonymousCarriers,
  /** A row saved before it read a GraphQL answer's errors holds none. */
  graphqlErrors: z
    .strictObject({ kind: z.enum(['refused', 'partial']), erroredFields: z.array(text).readonly() })
    .optional(),
  workerId: z.string(),
  roundId: z.string(),
  undeclaredAction,
  wireObservedServedIdParams,
  attestedOwners,
}
/** A fork saved before it named its `S_0` shares its start with no other. */
const baselineEpoch = z
  .discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('attested'), id: text }),
    z.strictObject({ kind: z.literal('unread') }),
  ])
  .default({ kind: 'unread' })
  .transform(e => s0EpochOf(e.kind === 'attested' ? e.id : null))
const universeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('canonical') }),
  z.strictObject({ kind: z.literal('fork'), forkId: text, baselineEpoch }),
  z.strictObject({ kind: z.literal('unattested') }),
])
/** An older row named only an issued credential, and one older still only the cookie its redirect stored. */
function liftCredential<
  A extends {
    readonly credentialBearing?: CredentialBearing | undefined
    readonly credentialIssued?: z.infer<typeof issuance> | undefined
    readonly redirectTarget?: z.infer<typeof redirectReading> | undefined
  },
>({ credentialBearing: saved, credentialIssued, ...answer }: A) {
  const isStored = answer.redirectTarget?.effect === 'session_cookie_issued'
  const issued = issuedCredentialOf(credentialIssued ?? (isStored ? 'cookie' : 'none'))
  return { ...answer, credentialBearing: saved ?? issued }
}
const answerSchema = z
  .strictObject({ ...legacyAnswerFields, universe: universeSchema })
  .transform(liftCredential)
/** A version-2 or version-3 answer never recorded its universe: it is `unattested`, never assumed to be the live target's. */
const legacyAnswerSchema = z
  .strictObject(legacyAnswerFields)
  .transform(a => liftCredential({ ...a, universe: { kind: 'unattested' as const } }))

/** Folded again on read: a saved name that is data never comes back as one. */
const paramFields = { plane: z.enum(PARAM_PLANES), name: text.transform(schemaParamNameOf) }
const paramName = z.strictObject(paramFields)
/** A row saved before it named its sources: only a schema declares an argument; what declared a field is not known. */
const declaredParam = z
  .strictObject({
    ...paramFields,
    sources: z.array(z.enum(PARAM_DECLARATION_SOURCES)).readonly().optional(),
  })
  .transform(({ sources, ...param }) => ({
    ...param,
    sources: sources ?? (param.plane === 'graphql_arg' ? (['graphql'] as const) : []),
  }))
/** A row saved before it kept what the target answered: the name was sent, and nothing says a request with it was served. */
const sentParam = z.strictObject({ ...paramFields, explored: z.boolean().default(false) })

const proofFields = {
  phase,
  oracle: text,
  persona: z.string(),
  reasonCode: z.string().nullable(),
  attempts: z.number().int().positive(),
  undeclaredAction,
  wireObservedServedIdParams,
}
const verdictSchema = z.discriminatedUnion('kind', [
  // A confirmation without its host receipt would settle work no kernel confirmed.
  z.strictObject({ kind: z.literal('confirmed'), receiptId: text }),
  z.strictObject({
    kind: z.literal('kernel_judged'),
    outcome: z.enum(['enforced_control', 'not_applicable', 'open']),
  }),
  z.strictObject({
    kind: z.literal('policy_sealed'),
    outcome: z.literal('open'),
    /** A row saved before its verdict held them names its claims beside it, or nowhere, and no round (`proofSchema`). */
    sealed: z
      .discriminatedUnion('kind', [
        z.strictObject({ kind: z.enum(['named', 'dropped']), claims: z.array(text).readonly() }),
        z.strictObject({ kind: z.literal('unnamed') }),
      ])
      .optional(),
    rounds: z.array(z.array(text).readonly()).readonly().default([]),
  }),
  z.strictObject({
    kind: z.literal('host_unarmed'),
    outcome: z.enum(['open', 'blocked_missing_prereq', 'transient_error']),
  }),
])
const savedProofSchema = z.strictObject({
  ...proofFields,
  attestedOwners,
  verdict: verdictSchema,
  /** A row saved before it named what its signed-out probe presented holds none, and settles no request known to present one. */
  anonymousCarriers,
  /** Where an older sealed row named its claims: read, never written. */
  sealedClaims: z.array(text).readonly().optional(),
  /** A row saved before it named the fact holds none, and settles nothing on it. */
  nonceReflection: z.enum(['live_markup', 'absent', 'unattested']).optional(),
  /** A row saved before it named the parameters it tested is unattributed. */
  probedInput: z
    .discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('params'), params: z.array(paramName).readonly() }),
      z.strictObject({ kind: z.literal('unattributed') }),
    ])
    .optional(),
})
const proofSchema = savedProofSchema.transform(({ sealedClaims: claims, verdict, ...proof }) => {
  if (verdict.kind !== 'policy_sealed') return { ...proof, verdict }
  const older =
    claims === undefined ? { kind: 'unnamed' as const } : { kind: 'named' as const, claims }
  return { ...proof, verdict: { ...verdict, sealed: verdict.sealed ?? older } }
})

const legacySettlementSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('kernel_judged'),
    outcome: z.enum(['confirmed', 'enforced_control', 'not_applicable', 'kernel_open']),
  }),
  z.strictObject({
    kind: z.literal('unjudged'),
    gap: z.enum(['host_unarmed', 'transient_error', 'blocked_missing_prereq']),
  }),
])

/** The verdict a version-3 settlement names (`null`: a confirmation without its receipt). */
function legacyVerdictOf(
  s: z.infer<typeof legacySettlementSchema>,
  receiptId: string | null,
): ProofSettlementState | null {
  switch (s.kind) {
    case 'kernel_judged':
      if (s.outcome === 'confirmed')
        return receiptId === null ? null : { kind: 'confirmed', receiptId }
      return { kind: s.kind, outcome: s.outcome === 'kernel_open' ? 'open' : s.outcome }
    case 'unjudged':
      return { kind: 'host_unarmed', outcome: s.gap === 'host_unarmed' ? 'open' : s.gap }
    default:
      return assertNever(s, 'legacy settlement')
  }
}

const legacyProofFields = {
  ...proofFields,
  outcome: z.enum([
    'confirmed',
    'enforced_control',
    'not_applicable',
    'blocked_missing_prereq',
    'transient_error',
    'open',
  ]),
  receiptId: text.nullable(),
}
const settledProofSchema = z.strictObject({
  ...legacyProofFields,
  settlement: legacySettlementSchema,
})

/** A version-3 proof spelled its verdict in three fields; ones that disagree refuse the row. */
function liftLegacyProof(
  { outcome, settlement, receiptId, ...proof }: z.infer<typeof settledProofSchema>,
  ctx: z.RefinementCtx,
) {
  const verdict = legacyVerdictOf(settlement, receiptId)
  const agrees =
    verdict !== null &&
    surfaceOutcomeOf(verdict) === outcome &&
    (verdict.kind === 'confirmed') === (receiptId !== null)
  if (agrees) return { ...proof, attestedOwners: [], verdict }
  ctx.addIssue({ code: 'custom', message: 'verdict fields disagree' })
  return z.NEVER
}
const legacyProofSchema = settledProofSchema.transform(liftLegacyProof)

/** The settlement a version-2 outcome names. Its `open` never said whether a kernel judged the round: read as unjudged. */
function settlementOfOutcome(outcome: ObligationOutcome): z.infer<typeof legacySettlementSchema> {
  switch (outcome) {
    case 'confirmed':
    case 'enforced_control':
    case 'not_applicable':
      return { kind: 'kernel_judged', outcome }
    case 'transient_error':
    case 'blocked_missing_prereq':
      return { kind: 'unjudged', gap: outcome }
    case 'open':
      return { kind: 'unjudged', gap: 'host_unarmed' }
    default:
      return assertNever(outcome, 'version-2 outcome')
  }
}

/** A version-2 proof is a version-3 one saved before it named its settlement. */
const unsettledProofSchema = z
  .strictObject(legacyProofFields)
  .transform((p, ctx) => liftLegacyProof({ ...p, settlement: settlementOfOutcome(p.outcome) }, ctx))

const operationFields = {
  origin: text,
  /** `METHOD /template[?dispatch][#protocol-op]`. */
  op: text,
  sources: z.array(
    z.enum(['declared_spec', 'served_spec', 'wire_index', 'source_attested', 'auth_custody']),
  ),
  /** Written only where the host attested it; an absent one (an older row included) is not spelled. */
  spelledInSource: z.boolean().default(false),
  /** Written only where a source route names one; an older row names none. */
  handlers: z.array(text).readonly().default([]),
  guardNotes: z.array(text).readonly().default([]),
  /** Each written only where there is one; an older row holds none. A sent name is saved only if the app declares it. */
  declaredParams: z.array(declaredParam).readonly().default([]),
  sentParams: z.array(sentParam).readonly().default([]),
  unreadRequests: z.number().int().nonnegative().default(0),
  /** How many untested sent names were left out because nothing declares them; an older row never counted them. */
  undeclaredSentCount: z.number().int().nonnegative().default(0),
}
const mounts = z.array(
  z.strictObject({
    kind: z.enum(['served_spec', 'root_redirect', 'auth_path']),
    origin: text,
    path: z.string().startsWith('/'),
  }),
)
const checkpointSchema = z.strictObject({
  version: z.literal(4),
  operations: z.array(
    z.strictObject({
      ...operationFields,
      answers: z.array(answerSchema),
      proofs: z.array(proofSchema),
    }),
  ),
  mounts,
})
/** Rows saved before answers named their universe and proofs their closed verdict: read, never written. */
const legacyBodyOf = <P extends z.ZodType>(proof: P) => ({
  operations: z.array(
    z.strictObject({
      ...operationFields,
      answers: z.array(legacyAnswerSchema),
      proofs: z.array(proof),
    }),
  ),
  mounts,
})
const readableCheckpointSchema = z.discriminatedUnion('version', [
  checkpointSchema,
  z.strictObject({ version: z.literal(3), ...legacyBodyOf(legacyProofSchema) }),
  z.strictObject({ version: z.literal(2), ...legacyBodyOf(unsettledProofSchema) }),
])

/** What a checkpoint holds: every recorded fact but the concrete paths (a resumed run probes its own). */
export type SurfaceCheckpointV4 = z.input<typeof checkpointSchema>

/** A checkpoint read back: its facts as the ledger takes them (`RunSurfaceLedger.restore`). */
export type RestorableSurface = Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>

export type SurfaceCheckpointRead =
  /** The run wrote none: it never closed a swarm session, or it predates checkpoints. */
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'loaded'; readonly surface: RestorableSurface }

export function surfaceCheckpointOf(s: RestorableSurface): SurfaceCheckpointV4 {
  const declaredNamesOf = declaredNamesReader(s.operations)
  const mountsOn = signInMountsOf(s.mounts)
  return {
    version: 4,
    operations: s.operations.map(o => {
      const { identity, sources, spelledInSource, handlers, guardNotes, answers } = o
      const { declaredParams, unreadRequests } = o
      const { sentParams, proofs } = declaredNamesOf(o)
      const undeclaredSentCount = undeclaredSentCountOf(
        o,
        sentParams,
        testedInputsOf(o, mountsOn(identity.origin)),
      )
      return {
        origin: identity.origin,
        op: identity.operation.key,
        sources: [...sources],
        ...(spelledInSource ? { spelledInSource } : {}),
        ...(handlers.length > 0 ? { handlers: [...handlers] } : {}),
        ...(guardNotes.length > 0 ? { guardNotes: [...guardNotes] } : {}),
        ...(declaredParams.length > 0 ? { declaredParams: [...declaredParams] } : {}),
        ...(sentParams.length > 0 ? { sentParams: [...sentParams] } : {}),
        ...(unreadRequests > 0 ? { unreadRequests } : {}),
        ...(undeclaredSentCount > 0 ? { undeclaredSentCount } : {}),
        answers: [...answers],
        proofs: [...proofs],
      }
    }),
    mounts: [...s.mounts],
  }
}

/** The identity `origin` + `op` name; `null` unless they are already in canonical form. */
function identityOf(origin: string, op: string): OperationIdentity | null {
  const at = op.indexOf(' ')
  const out = sourceIdentityOf({ origin, method: op.slice(0, at), path: op.slice(at + 1) })
  if (out.kind === 'rejected') return null
  const { identity } = out
  return identity.origin === origin && identity.operation.key === op ? identity : null
}

/** Whether a request to `identity` that sent `action` leaves exactly it out of the key. */
const isActionCanonical = (
  { origin, operation }: OperationIdentity,
  action: string | undefined,
): boolean => {
  if (action === undefined) return true
  const { method, template } = operation
  return undeclaredActionOf({ origin, method, path: `${template}?${action}` }, operation) === action
}

const canonicalOriginOf = (raw: string): CanonicalOrigin | null => {
  const origin = toCanonicalOrigin(raw)
  return origin === raw ? origin : null
}

/** Parse an untrusted (`JSON.parse`d) checkpoint body. */
export function parseSurfaceCheckpoint(
  body: unknown,
): Exclude<SurfaceCheckpointRead, { readonly kind: 'absent' }> {
  const parsed = readableCheckpointSchema.safeParse(body)
  if (!parsed.success) {
    const [issue] = parsed.error.issues
    return { kind: 'invalid', reason: `${issue?.path.join('.') ?? ''}: ${issue?.code ?? ''}` }
  }
  const operations: SurfaceOperationRecord[] = []
  for (const { origin, op, ...facts } of parsed.data.operations) {
    const identity = identityOf(origin, op)
    if (identity === null) return { kind: 'invalid', reason: 'operation_not_canonical' }
    const named = [...facts.answers, ...facts.proofs]
    if (!named.every(f => isActionCanonical(identity, f.undeclaredAction)))
      return { kind: 'invalid', reason: 'action_not_canonical' }
    const unkept = { paramSlots: [], liveExemplar: null, mountPaths: [] }
    operations.push({ identity, ...facts, ...unkept })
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

/** (Over)write the run's checkpoint row in one transaction. */
export function writeSurfaceCheckpoint(
  options: FrontierStoreOptions,
  surface: RestorableSurface,
): void {
  new FrontierStore(options).put({
    itemKey: CHECKPOINT_ITEM_KEY,
    lane: CHECKPOINT_LANE,
    origin: '',
    classSig: CHECKPOINT_ITEM_KEY,
    status: 'saved',
    tieKey: CHECKPOINT_ITEM_KEY,
    features: {},
    payload: surfaceCheckpointOf(surface),
    attempts: 0,
  })
}

/** The operations this run sent nothing to, nor proved on (`wasSent`). */
export const untestedIn = ({
  operations,
}: Pick<RunSurfaceSnapshot, 'operations'>): readonly SurfaceOperationRecord[] =>
  operations.filter(operation => !wasSent(operation))

const checkpointRowCodec: RowCodec<{ lane: string; payload_json: string }> = {
  source: FRONTIER_ITEMS_TABLE,
  columns: { lane: sqlText, payload_json: sqlText },
}

function readCheckpointRow(db: DatabaseSync, runId: string): SurfaceCheckpointRead {
  const table = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(FRONTIER_ITEMS_TABLE)
  if (table === undefined) return { kind: 'absent' }
  const found = db
    .prepare(
      `SELECT lane, payload_json FROM ${FRONTIER_ITEMS_TABLE} WHERE run_id = ? AND item_key = ?`,
    )
    .get(runId, CHECKPOINT_ITEM_KEY)
  const row = decodeOptionalRow(checkpointRowCodec, found)
  if (row === undefined) return { kind: 'absent' }
  return row.lane === CHECKPOINT_LANE
    ? parseSurfaceCheckpoint(JSON.parse(row.payload_json))
    : { kind: 'invalid', reason: 'wrong_lane' }
}

/**
 * Only reads: a `FrontierStore` brings the table's schema up to date when it opens, which fails on a read-only database
 * an older Kovo wrote.
 */
export function readSurfaceCheckpoint({
  db,
  runId,
}: {
  readonly db: DatabaseSync | string
  readonly runId: string
}): SurfaceCheckpointRead {
  if (typeof db !== 'string') return readCheckpointRow(db, runId)
  if (!existsSync(db)) return { kind: 'absent' }
  const own = new DatabaseSync(db, { readOnly: true })
  try {
    return readCheckpointRow(own, runId)
  } finally {
    own.close()
  }
}

/**
 * `surface` as another run's: every answer and verdict in it is `prior_run` to the run that starts from it, which has sent
 * no parameter yet.
 */
export const asPriorRun = ({ operations, mounts }: RestorableSurface): RestorableSurface => ({
  operations: operations.map(o => ({
    ...o,
    answers: o.answers.map(a => ({ ...a, phase: 'prior_run' as const })),
    proofs: o.proofs.map(p => ({ ...p, phase: 'prior_run' as const })),
    sentParams: [],
    unreadRequests: 0,
    undeclaredSentCount: 0,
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
