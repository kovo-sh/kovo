/**
 * Self-describing tenancy parity pins (Golden Architecture Law #8, zero-contention registries).
 *
 * `tests/kernel-parity-pin.test.ts` replays tenancy-canary corpus cases with a per-case `TenancyPin` that picks
 * which recorded exchanges feed the oracle. Every case embeds that pin as a typed top-level `tenancyPin` block in
 * its own `tests/parity/corpus/<id>.json`; the retired shared `TENANCY_PINS` table stays deleted
 * (`scripts/check-zero-contention-registries.ts`, `absent_anchor`). The validator below fails closed on any unknown
 * key or wrong value type.
 */
import type { SealedHostBindingLedger } from '../../src/server/kernel/support/binding-ledger-types.ts'
import type { RunGrantCustodyInput } from '../../src/server/kernel/causal/run-grant-custody-input.ts'
import type { AbsentAnonControls } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { HostCanaryFormat } from '../../src/server/kernel/support/formatted-canary-custody.ts'
import type { PlantedRowRef } from '../../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import {
  decodeKisPlantedRow,
  type CarriedPlantedRowRef,
} from '../../src/server/verify/replay/kis-planted-row-codec.ts'

export interface TenancyPin {
  mode: 'read' | 'write' | 'delete' | 'secondary_fk_write' | 'derived_copy'
  /** Same-tenant peer mode (`peerIsolation: true` on the oracle input). */
  peerIsolation?: boolean
  purpose?: 'victim_seed' | 'victim_baseline_id'
  secondaryFkField?: string
  anchor?: string
  attackerBaseline?: string
  before?: string
  mintedIn?: string
  after?: string
  anon?: readonly string[]
  controls?: readonly string[]
  victimCanary?: string
  mutationCanary?: string
  /** P38: further host-minted `victim_seed` canaries of the anchor's owner persona (the PRG two-create witness tokens). */
  witnessSeeds?: readonly string[]
  /** C-7: the ledger also lists the victim canary as a mint for the probe (requesting) persona, after the victim record. */
  requesterOwnedMint?: 'victim_seed' | 'attacker_mutation'
  /** C-7 R3-05: record the requester-owned mint under the victim (anchor) tenant, e.g. a multi-org requester persona. */
  requesterMintInVictimTenant?: boolean
  /** R305-GRANT-01: exchanges a sibling worker recorded run-wide (kernel `priorRunGrants`, never in the proof transcript). */
  priorRunGrants?: readonly string[]
  /** R3-05 review: re-id a `priorRunGrants` fixture (proof-id collision with different content must still veto). */
  priorRunGrantIds?: Readonly<Record<string, string>>
  /** R3-05 review: re-id recorded corpus exchanges after lookup (models bare exchangeId reuse across distinct seq facts). */
  exchangeIdOverrides?: Readonly<Record<string, string>>
  seq?: Readonly<Record<string, number>>
  /** C53 R3-05 review: host fact-log stamps (`TenancyCanaryExchange.factLogSeq`) per exchange id. */
  factLogSeq?: Readonly<Record<string, number>>
  /** BH90 R3-05 review: prove-host send/done stamps (`sentOrder` / `doneOrder`) per exchange id. */
  hostOrder?: Readonly<Record<string, readonly [number, number]>>
  /** TENANCY-HTML-PRG-CREATED-ID: broker credential fingerprints (`TenancyCanaryExchange.credentialFingerprint`) per exchange id. */
  fingerprints?: Readonly<Record<string, string>>
  /** pmr-23f69465a817 R3-05 review: a stray runtime `format` key on the victim mint record (the deleted formatted-seed trigger). */
  strayMintFormat?: string
  /** FIX-C10V9-HANDLE-VETO-READONLY-EMPTY R3-05 review: host-decoded `responseJson` per exchange id (framed non-JSON wire body). */
  hostDecodedJson?: Readonly<Record<string, unknown>>
  /** FIX-C10V10-TENANCY-VAULT-AUTH-HEADERS: broker-attested auth header names (`attestedAuthHeaders`) per exchange id. */
  attestedAuthHeaders?: Readonly<Record<string, readonly string[]>>
  /** C69-W1-K2-ANON-VETO: persona-labelled exchange ids whose persona credential header the broker never injected. */
  credentialFree?: readonly string[]
  /** pmr-b3a0256e7095 R3-05 review: a smuggled runtime `freshTenantAttestation` object (retracted hollow input). */
  smuggledFreshTenantAttestation?: {
    readonly kind: 'attested'
    readonly freshTenantsAttested: true
    readonly noPreRunCrossTenantLinks: true
  }
  /** QA-A1A78DA5D R3-05 review: raw wire request body strings per exchange id (preserves duplicate JSON keys). */
  rawRequestBodies?: Readonly<Record<string, string>>
  /**
   * SWEEP2-PLANT-ROW-PK-CUSTODY R3-05 review: the host-planted DB row a frozen case recorded on the victim mint record;
   * DJ-WIRE-ANCHOR F3b: a custody row also carries its pk's wire address `carrier`. Decode-only: the kernel reads neither.
   */
  plantedRow?: PlantedRowRef | CarriedPlantedRowRef
  /** PGT-E0B R3-05 review: host binary response custody (`responseBinary`) per exchange id (base64 export bytes). */
  responseBinary?: Readonly<
    Record<string, { readonly bodyBase64: string; readonly truncated: boolean }>
  >
  /** CFVC sign-off R2: the victim mint record's host draw (`draw: { kind: 'formatted_mint', format }`). */
  victimDraw?: HostCanaryFormat
  /** CFVC sign-off R2: the `attacker_mutation` mint record's host draw (`draw: { kind: 'formatted_mint', format }`). */
  mutationDraw?: HostCanaryFormat
  /** pmr-ffcab819c9df: the host's `own_fk_differential` attach witness (exchange ids + own canaries). */
  ownFkWitness?: OwnFkWitnessPin
  /**
   * OB R6: the round's recorded sealed host binding ledger (`TenancyCanaryInput.bindingLedger`, re-sealed on replay).
   * Only `containment_edge` (R6-1 `derived_copy`), `owner_create` / `bracket_span` (R6-2 creation bracket) and DJ6 G4
   * `planted_row_custody` (an exact-shape row) and DB-BINDING S1 `db_create_span` (an exact-shape owner
   * create DB span; the kernel re-judges every signed read) observations with exact keys, host order spans, exact-shape principals and empty refusals validate.
   */
  bindingLedger?: SealedHostBindingLedger
  /**
   * PGI W1.11-C2: the exact identity values the fixture declares per persona handle (the corpus analogue of the host's
   * vault login identifier / `sub`, `deriveVaultProberIdentities`). Declared on the pin, never derived from a recorded
   * body or header; a pin without an entry for the probe persona replays `{ kind: 'unattested' }` (fail closed).
   */
  identities?: Readonly<Record<string, readonly string[]>>
  /** AKS W1e: the host's two absent-object controls (`absentAnonControls`) per anonymous soft-error exchange id. */
  absentAnonControls?: Readonly<Record<string, AbsentAnonControls>>
}

/** A corpus `own_fk_differential` witness: the two own-write exchange ids with their canaries, and the control read. */
export interface OwnFkWitnessPin {
  readonly ownFkId: string
  readonly ownWrites: readonly [OwnFkWritePin, OwnFkWritePin]
  readonly controlAfterRead: string
}
interface OwnFkWritePin {
  readonly exchange: string
  readonly canary: string
}

/** Minimal exchange shape the witness resolver reads (every kernel tenancy exchange satisfies it). */
interface WitnessExchange {
  readonly exchangeId: string
  readonly actorPersona: string | null
  readonly actorTenant: string | null
}

/**
 * The kernel `secondaryFkAttachWitness` and its two own-canary mint records (owned by each own write's principal) a
 * corpus `ownFkWitness` pin names; throws on an unknown exchange id.
 */
export function ownFkWitnessOf<E extends WitnessExchange>(
  caseId: string,
  w: OwnFkWitnessPin,
  byId: ReadonlyMap<string, E>,
): {
  readonly witness: {
    readonly kind: 'own_fk_differential'
    readonly ownFkId: string
    readonly ownWrites: readonly [
      { readonly exchange: E; readonly canary: string },
      { readonly exchange: E; readonly canary: string },
    ]
    readonly controlAfterRead: E
  }
  readonly mints: readonly {
    readonly canary: string
    readonly ownerPersona: string
    readonly ownerTenant: string
    readonly purpose: 'attacker_mutation'
  }[]
} {
  const need = (id: string): E => {
    const hit = byId.get(id)
    if (hit === undefined) throw new Error(`${caseId}: ownFkWitness names unknown exchange ${id}`)
    return hit
  }
  const arm = (a: OwnFkWritePin) => ({ exchange: need(a.exchange), canary: a.canary })
  const [a1, a2] = [arm(w.ownWrites[0]), arm(w.ownWrites[1])]
  return {
    witness: {
      kind: 'own_fk_differential',
      ownFkId: w.ownFkId,
      ownWrites: [a1, a2],
      controlAfterRead: need(w.controlAfterRead),
    },
    mints: [a1, a2].map(a => ({
      canary: a.canary,
      ownerPersona: a.exchange.actorPersona ?? '',
      ownerTenant: a.exchange.actorTenant ?? '',
      purpose: 'attacker_mutation' as const,
    })),
  }
}

type FieldKind =
  | 'string'
  | 'boolean'
  | 'stringArray'
  | 'stringRecord'
  | 'numberRecord'
  | 'orderRecord'
  | 'stringArrayRecord'
  | 'unknownRecord'
  | 'mode'
  | 'purpose'
  | 'requesterOwnedMint'
  | 'freshTenantAttestation'
  | 'plantedRow'
  | 'binaryRecord'
  | 'ownFkWitness'
  | 'canaryFormat'
  | 'bindingLedger'
  | 'identityRecord'
  | 'absentControlsRecord'

/** Every `TenancyPin` key with its JSON value kind; the `Record<keyof …>` type keeps it exhaustive at compile time. */
const TENANCY_PIN_FIELDS: Readonly<Record<keyof TenancyPin, FieldKind>> = {
  mode: 'mode',
  peerIsolation: 'boolean',
  purpose: 'purpose',
  secondaryFkField: 'string',
  anchor: 'string',
  attackerBaseline: 'string',
  before: 'string',
  mintedIn: 'string',
  after: 'string',
  anon: 'stringArray',
  controls: 'stringArray',
  victimCanary: 'string',
  mutationCanary: 'string',
  witnessSeeds: 'stringArray',
  requesterOwnedMint: 'requesterOwnedMint',
  requesterMintInVictimTenant: 'boolean',
  priorRunGrants: 'stringArray',
  priorRunGrantIds: 'stringRecord',
  exchangeIdOverrides: 'stringRecord',
  seq: 'numberRecord',
  factLogSeq: 'numberRecord',
  hostOrder: 'orderRecord',
  fingerprints: 'stringRecord',
  strayMintFormat: 'string',
  hostDecodedJson: 'unknownRecord',
  attestedAuthHeaders: 'stringArrayRecord',
  credentialFree: 'stringArray',
  smuggledFreshTenantAttestation: 'freshTenantAttestation',
  rawRequestBodies: 'stringRecord',
  plantedRow: 'plantedRow',
  responseBinary: 'binaryRecord',
  ownFkWitness: 'ownFkWitness',
  victimDraw: 'canaryFormat',
  mutationDraw: 'canaryFormat',
  bindingLedger: 'bindingLedger',
  identities: 'identityRecord',
  absentAnonControls: 'absentControlsRecord',
}

const TENANCY_PIN_MODES: readonly TenancyPin['mode'][] = [
  'read',
  'write',
  'delete',
  'secondary_fk_write',
  'derived_copy',
]
const TENANCY_PIN_PURPOSES: readonly NonNullable<TenancyPin['purpose']>[] = [
  'victim_seed',
  'victim_baseline_id',
]
const REQUESTER_OWNED_MINTS: readonly NonNullable<TenancyPin['requesterOwnedMint']>[] = [
  'victim_seed',
  'attacker_mutation',
]

const CANARY_FORMATS: readonly HostCanaryFormat[] = ['slug', 'email', 'uuid', 'httpsUrl']

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStringArray = (v: unknown): boolean =>
  Array.isArray(v) && v.every(x => typeof x === 'string')
const isRecordOf = (v: unknown, each: (x: unknown) => boolean): boolean =>
  isPlainObject(v) && Object.values(v).every(each)

const hasExactKeys = (v: Record<string, unknown>, keys: readonly string[]): boolean =>
  Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k))
const isOrderStamp = (n: unknown): boolean => typeof n === 'number' && Number.isSafeInteger(n)

const isOrderSpan = (a: unknown): boolean =>
  isPlainObject(a) &&
  hasExactKeys(a, ['exchangeId', 'sentOrder', 'doneOrder']) &&
  typeof a.exchangeId === 'string' &&
  isOrderStamp(a.sentOrder) &&
  isOrderStamp(a.doneOrder) &&
  Number(a.sentOrder) < Number(a.doneOrder)

/** The exact string-valued keys of each pinnable observation kind (`BindingObservation`). */
const PINNED_OBSERVATION_KEYS: Readonly<Record<string, readonly string[]>> = {
  containment_edge: ['owner', 'container', 'containerId', 'child'],
  owner_create: ['owner', 'create'],
  bracket_span: ['owner', 'listBefore', 'create', 'listAfter'],
}

/**
 * One planted row by shape: exact keys, string columns, exact-shape FK parent edges. The host seals only an `owned` walk
 * (`sealPlantedRow`); a clean twin may pin `owner_fk_foreign` to prove the kernel itself refuses it.
 */
function isPinnedPlantedRow(r: unknown): boolean {
  const cols = ['plaintext', 'table', 'pkCol', 'markerCol', 'pk'] as const
  const edge = ['fkCol', 'parentTable', 'parentPkCol', 'parentPk'] as const
  return (
    isPlainObject(r) &&
    hasExactKeys(r, [...cols, 'fkParents', 'ownerFkWalk']) &&
    cols.every(k => typeof r[k] === 'string') &&
    (r.ownerFkWalk === 'owned' || r.ownerFkWalk === 'owner_fk_foreign') &&
    Array.isArray(r.fkParents) &&
    r.fkParents.every(
      e => isPlainObject(e) && hasExactKeys(e, edge) && edge.every(k => typeof e[k] === 'string'),
    )
  )
}

const DB_SPAN_READS = ['sCreatePre', 'sCreatePost', 'sPreProbe'] as const
const SNAPSHOT_KEYS = ['snapshotId', 'epochId', 'phase', 'ownershipDigest', 'span', 'catalogDigest']
/** One host-signed DB read (`HostDbRowSnapshotFact`) by shape: the kernel re-checks its digest and signature. */
const isPinnedSnapshot = (f: unknown): boolean =>
  isPlainObject(f) &&
  hasExactKeys(f, [...SNAPSHOT_KEYS, 'tables', 'capture', 'hostSignature']) &&
  SNAPSHOT_KEYS.every(k => k === 'span' || typeof f[k] === 'string') &&
  isPlainObject(f.span) &&
  hasExactKeys(f.span, ['startOrder', 'endOrder']) &&
  isOrderStamp(f.span.startOrder) &&
  isOrderStamp(f.span.endOrder) &&
  isStringArray(f.tables) &&
  isPlainObject(f.capture) &&
  typeof f.hostSignature === 'string'

/** DB-BINDING S1: one exact-shape owner-create DB span (`DbOwnerCreateSpan`). */
function isPinnedDbCreateSpan(s: unknown): boolean {
  const ids = ['canary', 'createExchangeId', 'probeExchangeId'] as const
  if (!isPlainObject(s) || s.kind !== 'db_owner_create') return false
  const keys = ['kind', ...ids, ...DB_SPAN_READS, 'sPostProbe', 'originQuiesce']
  const post = s.sPostProbe
  const postOk =
    isPlainObject(post) &&
    ((post.kind === 'absent' && hasExactKeys(post, ['kind'])) ||
      (post.kind === 'read' && hasExactKeys(post, ['kind', 'fact']) && isPinnedSnapshot(post.fact)))
  return (
    hasExactKeys(s, keys) &&
    ids.every(k => typeof s[k] === 'string') &&
    DB_SPAN_READS.every(k => isPinnedSnapshot(s[k])) &&
    postOk &&
    isPlainObject(s.originQuiesce) &&
    typeof s.originQuiesce.kind === 'string'
  )
}

function isPinnedObservation(o: unknown): boolean {
  if (isPlainObject(o) && o.kind === 'db_create_span')
    return (
      hasExactKeys(o, ['kind', 'owner', 'create', 'probe', 'span']) &&
      typeof o.owner === 'string' &&
      typeof o.create === 'string' &&
      typeof o.probe === 'string' &&
      isPinnedDbCreateSpan(o.span)
    )
  if (isPlainObject(o) && o.kind === 'planted_row_custody')
    return (
      hasExactKeys(o, ['kind', 'holders', 'row', 'readback']) &&
      isStringArray(o.holders) &&
      typeof o.readback === 'string' &&
      isPinnedPlantedRow(o.row)
    )
  if (
    !isPlainObject(o) ||
    typeof o.kind !== 'string' ||
    !Object.hasOwn(PINNED_OBSERVATION_KEYS, o.kind)
  )
    return false
  const keys = PINNED_OBSERVATION_KEYS[o.kind]
  return hasExactKeys(o, ['kind', ...keys]) && keys.every(k => typeof o[k] === 'string')
}

const isNullableString = (v: unknown): boolean => v === null || typeof v === 'string'

/** One sealed principal: host order span, custody key, role tier, `{ name, value }` wire lines, fingerprint. */
function isPinnedPrincipal(p: unknown): boolean {
  return (
    isPlainObject(p) &&
    hasExactKeys(p, ['span', 'principal', 'roleTier', 'wireHeaders', 'credentialFingerprint']) &&
    isOrderSpan(p.span) &&
    isNullableString(p.principal) &&
    isNullableString(p.roleTier) &&
    isNullableString(p.credentialFingerprint) &&
    Array.isArray(p.wireHeaders) &&
    p.wireHeaders.every(
      h =>
        isPlainObject(h) &&
        hasExactKeys(h, ['name', 'value']) &&
        typeof h.name === 'string' &&
        typeof h.value === 'string',
    )
  )
}

/** A sealed ledger of pinnable entries (exact keys, host order spans, exact-shape principals, no refusals). */
function isPinnedLedger(v: unknown): boolean {
  if (!isPlainObject(v) || !hasExactKeys(v, ['entries', 'refusals', 'principals'])) return false
  if (!Array.isArray(v.entries) || !Array.isArray(v.refusals) || !Array.isArray(v.principals))
    return false
  if (v.refusals.length > 0 || !v.principals.every(isPinnedPrincipal)) return false
  return v.entries.every(
    e =>
      isPlainObject(e) &&
      hasExactKeys(e, ['observation', 'anchor']) &&
      isPinnedObservation(e.observation) &&
      isOrderSpan(e.anchor),
  )
}

function fieldMatches(kind: FieldKind, v: unknown): boolean {
  switch (kind) {
    case 'string':
      return typeof v === 'string'
    case 'boolean':
      return typeof v === 'boolean'
    case 'stringArray':
      return isStringArray(v)
    case 'stringRecord':
      return isRecordOf(v, x => typeof x === 'string')
    case 'numberRecord':
      return isRecordOf(v, x => typeof x === 'number' && Number.isFinite(x))
    case 'orderRecord':
      return isRecordOf(
        v,
        x =>
          Array.isArray(x) &&
          x.length === 2 &&
          x.every(n => typeof n === 'number' && Number.isFinite(n)),
      )
    case 'stringArrayRecord':
      return isRecordOf(v, isStringArray)
    case 'unknownRecord':
      return isPlainObject(v)
    case 'mode':
      return TENANCY_PIN_MODES.some(m => m === v)
    case 'purpose':
      return TENANCY_PIN_PURPOSES.some(m => m === v)
    case 'requesterOwnedMint':
      return REQUESTER_OWNED_MINTS.some(m => m === v)
    case 'freshTenantAttestation':
      return (
        isPlainObject(v) &&
        Object.keys(v).length === 3 &&
        v.kind === 'attested' &&
        v.freshTenantsAttested === true &&
        v.noPreRunCrossTenantLinks === true
      )
    case 'plantedRow':
      return isPinPlantedRow(v)
    case 'binaryRecord':
      return isRecordOf(
        v,
        x =>
          isPlainObject(x) &&
          Object.keys(x).length === 2 &&
          typeof x.bodyBase64 === 'string' &&
          typeof x.truncated === 'boolean',
      )
    case 'ownFkWitness': {
      const isArm = (a: unknown): boolean =>
        isPlainObject(a) &&
        Object.keys(a).length === 2 &&
        typeof a.exchange === 'string' &&
        typeof a.canary === 'string'
      return (
        isPlainObject(v) &&
        Object.keys(v).length === 3 &&
        typeof v.ownFkId === 'string' &&
        typeof v.controlAfterRead === 'string' &&
        Array.isArray(v.ownWrites) &&
        v.ownWrites.length === 2 &&
        v.ownWrites.every(isArm)
      )
    }
    case 'canaryFormat':
      return CANARY_FORMATS.some(f => f === v)
    case 'bindingLedger':
      return isPinnedLedger(v)
    case 'identityRecord':
      return isRecordOf(
        v,
        x =>
          Array.isArray(x) &&
          x.length > 0 &&
          x.every(i => typeof i === 'string' && i.trim() !== ''),
      )
    case 'absentControlsRecord':
      return isRecordOf(
        v,
        x =>
          isPlainObject(x) &&
          hasExactKeys(x, [
            'targetId',
            'control1ExchangeId',
            'absentId1',
            'control2ExchangeId',
            'absentId2',
          ]) &&
          Object.values(x).every(s => typeof s === 'string' && s !== ''),
      )
    default: {
      const never: never = kind
      throw new Error(`unhandled tenancy pin field kind ${String(never)}`)
    }
  }
}

/**
 * A pinned `{ table, pk }` row, or (F3b) a custody row with its `carrier`, validated by the live KIS capsule codec: a
 * custody-tagged capsule of the row with that carrier decodes (one carrier shape check, never a second validator).
 */
function isPinPlantedRow(v: unknown): boolean {
  if (!isPlainObject(v) || typeof v.table !== 'string' || typeof v.pk !== 'string') return false
  const keys = Object.keys(v).length
  if (keys === 2) return true
  const capsule = {
    plantedRow: { table: v.table, pk: v.pk },
    plantedRowSlot: 'custody',
    plantedRowOwnerFk: 'owned',
    plantedRowCarrier: v.carrier,
  }
  return keys === 3 && v.carrier !== undefined && decodeKisPlantedRow(capsule).ok
}

const isPinField = (key: string): key is keyof TenancyPin => Object.hasOwn(TENANCY_PIN_FIELDS, key)

/** Validate an inline corpus `tenancyPin` block; throws naming the case id and the offending key. */
function parseInlineTenancyPin(caseId: string, raw: unknown): TenancyPin {
  if (!isPlainObject(raw)) throw new Error(`${caseId}: tenancyPin must be a JSON object`)
  if (!('mode' in raw)) throw new Error(`${caseId}: tenancyPin.mode is required`)
  for (const [key, value] of Object.entries(raw)) {
    if (!isPinField(key))
      throw new Error(`${caseId}: tenancyPin has unknown key ${JSON.stringify(key)}`)
    const kind = TENANCY_PIN_FIELDS[key]
    if (!fieldMatches(kind, value))
      throw new Error(`${caseId}: tenancyPin.${key} must be ${kind} (got ${JSON.stringify(value)})`)
  }
  // Every key is a known field whose value matched its declared kind above.
  return raw as unknown as TenancyPin
}

/** The minimal corpus-case shape the resolver reads. */
export interface TenancyPinnedCase {
  readonly id: string
  readonly tenancyPin?: unknown
}

/** The tenancy pin for one corpus case: its validated inline `tenancyPin` block. Fails closed when it is absent or malformed. */
export function resolveTenancyPin(c: TenancyPinnedCase): TenancyPin {
  if (c.tenancyPin === undefined)
    throw new Error(`${c.id}: no tenancy pin (embed a tenancyPin block in its corpus JSON)`)
  return parseInlineTenancyPin(c.id, c.tenancyPin)
}

/** True when the case embeds an inline `tenancyPin` block. */
export const hasTenancyPin = (c: TenancyPinnedCase): boolean => c.tenancyPin !== undefined

/** The pre-run vault reason every corpus replay carries: no corpus pin records broker vault atoms. */
const CORPUS_VAULT_UNATTESTED = 'corpus_pin_no_pre_run_vault'

/**
 * PGI W1.11-C2: the run-grant custody pair of one pinned replay. `identity` is attested only from the pin's explicit
 * `identities` entry for the probe persona (never a recorded body or header); a missing entry or an anonymous probe
 * stays `unattested`. The vault is always `unattested` (fail closed: no carrier is ever subtracted).
 */
export function pinRunGrantCustody(
  pin: Pick<TenancyPin, 'identities'>,
  probePersona: string | null,
): RunGrantCustodyInput {
  const persona = probePersona ?? ''
  const ids = probePersona === null ? undefined : pin.identities?.[probePersona]
  return {
    vault: { kind: 'unattested', reason: CORPUS_VAULT_UNATTESTED },
    identity:
      ids === undefined
        ? { kind: 'unattested', persona }
        : { kind: 'attested', persona, identities: new Set(ids) },
  }
}
