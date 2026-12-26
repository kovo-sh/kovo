/**
 * Recall v11 Move 0 — `$0`-LLM golden-transcript kernel corpus + stage-bitmask ledger.
 *
 * Used by `tests/v11-golden-kernel-corpus.test.ts` and the kernel/v11 suites. Loads the 50-entry
 * stage-bitmask ledger and the synthetic host-recorded transcript fixtures under
 * `tests/parity/golden-oss-transcripts/`, validates their invariants, and replays every fixture through the
 * real synchronous confirmation kernel (`createKernel()` public facade) — no LLM, no network, no I/O beyond
 * reading the JSON files. Recall v11 oracles (K2a `field_scope_rls`, K3 `intra_tenant_rbac` lattice, K4
 * `identity_binding`, M6b `anti_abuse_parity`) replay straight into their pure kernel oracles over the full
 * host-recorded fixture transcript (`replayV11Fixture`) — with zero dependency on the legacy (deleted) host claim
 * adjudicator or `verify/compiler/*` trace-proof compiler tree.
 *
 * Fixtures are generic multi-tenant SaaS mechanisms (`org_a` / `org_b`, `workspace`, `project`, `document`,
 * `item`): zero target-app identifiers, zero secrets. `assertGenericVocabulary` enforces that statically.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  assertSynchronousVerdict, buildEvidenceFactGraph, createKernel, evaluateAntiAbuseParity, type AntiAbuseExchange,
  type BoundKernel, type EvidenceFactGraph, type HostCanaryMintRecord, type IntraTenantRbacExchange,
  type IntraTenantRolePremise, type MintedCanaryInput, type RawFactExchangeInput, type TenancyCanaryExchange,
  type TenancyCanaryInput, type TenancyCanaryMode,
} from '../../src/server/kernel/index.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../src/server/protocol/operation-ir.ts'
import {
  attestPrincipalValue, freezeObservedAuthCustodyFacts, type ObservedAuthCustodyFacts,
} from '../../src/server/core/http/auth-custody-facts.ts'
import { parseJsonSafe } from '../../src/server/verify/adjudicator/v11-claim-adjudicator.ts'

export const GOLDEN_CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'tests', 'parity', 'golden-oss-transcripts')
export const LEDGER_PATH = join(GOLDEN_CORPUS_DIR, 'stage-bitmask-ledger.json')
export const FIXTURES_DIR = join(GOLDEN_CORPUS_DIR, 'fixtures')

// ---------------------------------------------------------------------------------------------
// Stage-bitmask ledger
// ---------------------------------------------------------------------------------------------

export const BLOCKING_STAGES = ['S0', 'S1', 'S2_3', 'S4', 'S5'] as const
export type BlockingStage = (typeof BLOCKING_STAGES)[number]
export const PRIMITIVES = ['existing', 'K1', 'K2a', 'K3', 'K4', 'AntiAbuse'] as const
export type RequiredPrimitive = (typeof PRIMITIVES)[number]
export const LEDGER_TRANSPORTS = ['rest', 'graphql', 'trpc', 'next-action', 'redirect'] as const
export type LedgerTransport = (typeof LEDGER_TRANSPORTS)[number]
export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof SEVERITIES)[number]
export type TargetPhase = 1 | 2 | 3

/** Family -> exact empirical count, the only phase it may target, and the primitives that may unlock it. */
export const FAMILY_SPECS = {
  phase1_baseline: { count: 22, phase: 1, primitives: ['existing', 'K1'] },
  nested_connect: { count: 4, phase: 2, primitives: ['existing', 'K2a'] },
  weak_permission_bfla: { count: 4, phase: 2, primitives: ['existing', 'K3'] },
  graphql_field_rls: { count: 4, phase: 2, primitives: ['existing', 'K2a'] },
  owner_demotion: { count: 1, phase: 2, primitives: ['existing', 'K3'] },
  step_up_2fa: { count: 2, phase: 2, primitives: ['existing', 'K3'] },
  dual_principal: { count: 10, phase: 3, primitives: ['existing', 'K4'] },
  anti_abuse: { count: 3, phase: 3, primitives: ['existing', 'AntiAbuse'] },
} as const satisfies Record<string, { count: number; phase: TargetPhase; primitives: readonly RequiredPrimitive[] }>
export type LedgerFamily = keyof typeof FAMILY_SPECS
export const LEDGER_SIZE = 50
/** `nested_connect` must carry exactly this many `critical` archetypes. */
export const NESTED_CONNECT_CRITICAL = 2

export interface LedgerEntry {
  readonly id: string
  readonly family: LedgerFamily
  readonly transport: LedgerTransport
  readonly severity: Severity
  readonly blockingStages: readonly BlockingStage[]
  readonly targetPhase: TargetPhase
  readonly requiredPrimitive: RequiredPrimitive
  readonly hasFixture: boolean
}

export interface StageBitmaskLedger {
  readonly version: number
  readonly legend: Readonly<Record<string, string>>
  readonly entries: readonly LedgerEntry[]
}

const ID_RE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/
const isOneOf = <T extends string>(xs: readonly T[], v: unknown): v is T => typeof v === 'string' && (xs as readonly string[]).includes(v)

export function loadLedger(path = LEDGER_PATH): StageBitmaskLedger {
  return JSON.parse(readFileSync(path, 'utf8')) as StageBitmaskLedger
}

/** Structural + distribution invariants of the ledger. Returns human-readable violations (empty = valid). */
export function validateLedger(ledger: StageBitmaskLedger): string[] {
  const errs: string[] = []
  const entries: readonly LedgerEntry[] = Array.isArray(ledger.entries) ? ledger.entries : []
  if (entries.length !== LEDGER_SIZE) errs.push(`ledger has ${entries.length} entries, expected ${LEDGER_SIZE}`)
  const seen = new Set<string>()
  const famCounts = new Map<string, number>()
  for (const e of entries) {
    const at = `ledger[${String(e.id)}]`
    if (typeof e.id !== 'string' || !ID_RE.test(e.id)) errs.push(`${at}: id must be kebab-case`)
    if (seen.has(e.id)) errs.push(`${at}: duplicate id`)
    seen.add(e.id)
    if (!Object.hasOwn(FAMILY_SPECS, e.family)) { errs.push(`${at}: unknown family ${String(e.family)}`); continue }
    famCounts.set(e.family, (famCounts.get(e.family) ?? 0) + 1)
    const spec = FAMILY_SPECS[e.family]
    if (!isOneOf(LEDGER_TRANSPORTS, e.transport)) errs.push(`${at}: invalid transport ${String(e.transport)}`)
    if (!isOneOf(SEVERITIES, e.severity)) errs.push(`${at}: invalid severity ${String(e.severity)}`)
    if (e.targetPhase !== spec.phase) errs.push(`${at}: targetPhase ${String(e.targetPhase)} != family phase ${spec.phase}`)
    if (!(spec.primitives as readonly string[]).includes(e.requiredPrimitive)) errs.push(`${at}: primitive ${String(e.requiredPrimitive)} not allowed for ${e.family}`)
    if (typeof e.hasFixture !== 'boolean') errs.push(`${at}: hasFixture must be boolean`)
    const stages = Array.isArray(e.blockingStages) ? e.blockingStages : []
    if (!stages.every(s => isOneOf(BLOCKING_STAGES, s))) errs.push(`${at}: invalid blocking stage`)
    if (new Set(stages).size !== stages.length) errs.push(`${at}: duplicate blocking stage`)
    if (stages.join() !== BLOCKING_STAGES.filter(s => stages.includes(s)).join()) errs.push(`${at}: blockingStages must be in S0..S5 order`)
    // S4 (kernel confirmation) blocks exactly when the kernel lacks the primitive; `existing` archetypes may still be
    // blocked upstream (S0-S2_3) or at reporting (S5).
    if ((e.requiredPrimitive === 'existing') === stages.includes('S4')) errs.push(`${at}: S4 must block iff requiredPrimitive is not existing`)
  }
  for (const [fam, spec] of Object.entries(FAMILY_SPECS)) {
    const n = famCounts.get(fam) ?? 0
    if (n !== spec.count) errs.push(`family ${fam}: ${n} entries, expected ${spec.count}`)
  }
  const nestedCritical = entries.filter(e => e.family === 'nested_connect' && e.severity === 'critical').length
  if (nestedCritical !== NESTED_CONNECT_CRITICAL) errs.push(`nested_connect: ${nestedCritical} critical, expected ${NESTED_CONNECT_CRITICAL}`)
  return errs
}

// ---------------------------------------------------------------------------------------------
// Golden transcript fixtures
// ---------------------------------------------------------------------------------------------

export type GoldenOracle =
  | 'tenancy_canary' | 'intra_tenant_rbac' | 'field_scope_rls' | 'identity_binding' | 'anti_abuse_parity'
const GOLDEN_ORACLES: readonly GoldenOracle[] = [
  'tenancy_canary', 'intra_tenant_rbac', 'field_scope_rls', 'identity_binding', 'anti_abuse_parity',
]
/** Recall v11 oracles replayed over the full host-recorded transcript (`replayV11Fixture`). */
const V11_ORACLES: ReadonlySet<GoldenOracle> = new Set(['intra_tenant_rbac', 'field_scope_rls', 'identity_binding', 'anti_abuse_parity'])

export interface GoldenPersona { readonly handle: string; readonly tenant: string; readonly role: string }

/** One host-recorded exchange (structural transcript; synthetic generic bodies only). */
export interface GoldenExchange {
  readonly id: string
  readonly seq: number
  readonly method: string
  readonly path: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseJson?: unknown
  readonly responseBody?: string
}

/** Oracle role bindings: exchange ids for each slot, plus host-attested facts (mint ledger, premise). */
export interface GoldenBindings {
  readonly probe: string
  readonly anon?: readonly string[]
  readonly controls?: readonly string[]
  readonly transcript?: readonly string[]
  readonly beforeRead?: string
  readonly afterRead?: string
  // tenancy_canary
  readonly mode?: TenancyCanaryMode
  readonly victimCanary?: string
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly victimSetup?: string
  readonly attackerBaseline?: string
  readonly mintLedger?: readonly HostCanaryMintRecord[]
  /** pmr-ffcab819c9df: the host's `own_fk_differential` attach witness (own-write / control-read exchange ids). */
  readonly ownFkWitness?: {
    readonly ownFkId: string
    readonly ownWrites: readonly [GoldenOwnWrite, GoldenOwnWrite]
    readonly controlAfterRead: string
  }
  // intra_tenant_rbac (premise.operationKey "@probe" resolves to the probe's decoded operation key)
  readonly premise?: IntraTenantRolePremise
  readonly privilegedControl?: string
  readonly capabilityUnlockBefore?: string
  readonly capabilityUnlockAfter?: string
  readonly targetTenant?: string
  readonly readbackMarker?: string
  readonly readbackField?: string
  // field_scope_rls (K2a): `victimCanary` + `mintLedger` attribute `c`; the probe is the p_low contract-violation witness.
  readonly objectId?: string
  readonly fieldPath?: string
  readonly privilegedRead?: string
  // identity_binding (K4): `victimCanary` + `mintLedger` attribute `c` to the owning principal; credential owner is host-resolved.
  readonly attacker?: string
  readonly victim?: string
  readonly binding?: string
  readonly selfRead?: string
  readonly victimIdentifiers?: readonly string[]
  // anti_abuse_parity (M6b): every same-target attempt in the window, then the post-burst valid control.
  readonly invalidBurst?: readonly string[]
  readonly validControl?: string
}

/** One own-FK write of a golden `ownFkWitness`: its exchange id and host-minted own canary. */
export interface GoldenOwnWrite {
  readonly exchange: string
  readonly canary: string
}

export interface GoldenFixture {
  readonly id: string
  /** Ledger entry id this fixture realizes. */
  readonly archetype: string
  readonly side: 'tp' | 'fp'
  /** FP clean twins name the TP fixture they mirror. */
  readonly twinOf?: string
  readonly description: string
  readonly transport: LedgerTransport
  readonly oracle: GoldenOracle
  /** Kernel verdict today. Must be false on every `fp` twin; a TP flips red when a Move unlocks it. */
  readonly expectedCurrentConfirm: boolean
  readonly origin: string
  readonly personas: readonly GoldenPersona[]
  readonly exchanges: readonly GoldenExchange[]
  readonly bindings: GoldenBindings
  /** Host login-capture custody facts (`anti_abuse_parity`): fixture-origin login routes, raw principals, carriers. */
  readonly authCustody?: GoldenAuthCustody
}

export interface GoldenAuthCustody {
  readonly loginTargets: readonly { readonly method: string; readonly path: string }[]
  readonly principals: readonly string[]
  readonly namespaces: readonly string[]
}

function fixtureAuthCustody(f: GoldenFixture): ObservedAuthCustodyFacts | undefined {
  const c = f.authCustody
  return c ? freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: c.loginTargets.map(t => ({ origin: f.origin, method: t.method, path: t.path })),
    attestedPrincipalValues: c.principals.map(p => attestPrincipalValue(p)), authLifecycleNamespaces: c.namespaces,
    idpOrigins: [], publicRoutes: [],
  }) : undefined
}

export function loadFixtures(dir = FIXTURES_DIR): GoldenFixture[] {
  return readdirSync(dir).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')) as GoldenFixture)
}

/** Ledger transport -> the kernel codec transport the probe must decode as (redirect terminals ride on REST). */
const KERNEL_TRANSPORT: Readonly<Record<LedgerTransport, ProtocolTransport>> = {
  rest: 'rest', graphql: 'graphql', trpc: 'trpc', 'next-action': 'next-action', redirect: 'rest',
}

/** Fixture shape + cross-reference invariants against the ledger. Returns violations (empty = valid). */
export function validateFixtures(fixtures: readonly GoldenFixture[], ledger: StageBitmaskLedger): string[] {
  const errs: string[] = []
  const byId = new Map(fixtures.map(f => [f.id, f]))
  const ledgerById = new Map(ledger.entries.map(e => [e.id, e]))
  if (byId.size !== fixtures.length) errs.push('duplicate fixture ids')
  for (const f of fixtures) {
    const at = `fixture[${f.id}]`
    const entry = ledgerById.get(f.archetype)
    if (!entry) { errs.push(`${at}: unknown archetype ${f.archetype}`); continue }
    if (!entry.hasFixture) errs.push(`${at}: ledger entry ${entry.id} has hasFixture=false`)
    if (f.transport !== entry.transport) errs.push(`${at}: transport ${f.transport} != ledger ${entry.transport}`)
    if (!GOLDEN_ORACLES.includes(f.oracle)) errs.push(`${at}: unknown oracle`)
    const exIds = new Set(f.exchanges.map(x => x.id))
    if (exIds.size !== f.exchanges.length) errs.push(`${at}: duplicate exchange ids`)
    const seqs = f.exchanges.map(x => x.seq)
    if (new Set(seqs).size !== seqs.length || !seqs.every(s => Number.isInteger(s) && s >= 0)) errs.push(`${at}: seq must be unique non-negative integers`)
    const handles = new Set(f.personas.map(p => p.handle))
    for (const x of f.exchanges) if (x.persona !== null && !handles.has(x.persona)) errs.push(`${at}: exchange ${x.id} has unknown persona`)
    for (const ref of boundExchangeIds(f.bindings)) if (!exIds.has(ref)) errs.push(`${at}: binding references missing exchange ${ref}`)
    if (f.side === 'fp') {
      if (f.expectedCurrentConfirm !== false) errs.push(`${at}: fp twin must expect confirmed=false`)
      const tp = f.twinOf ? byId.get(f.twinOf) : undefined
      if (!tp || tp.side !== 'tp' || tp.archetype !== f.archetype) errs.push(`${at}: fp twin must name a TP of the same archetype`)
    } else {
      if (!fixtures.some(x => x.side === 'fp' && x.twinOf === f.id)) errs.push(`${at}: TP has no paired clean-twin fp fixture`)
      // `existing` <=> the kernel confirms this archetype today.
      if ((entry.requiredPrimitive === 'existing') !== f.expectedCurrentConfirm) {
        errs.push(`${at}: expectedCurrentConfirm=${String(f.expectedCurrentConfirm)} disagrees with ledger primitive ${entry.requiredPrimitive}`)
      }
    }
  }
  for (const e of ledger.entries) {
    if (e.hasFixture && !fixtures.some(f => f.archetype === e.id && f.side === 'tp')) errs.push(`ledger[${e.id}]: hasFixture=true but no TP fixture`)
  }
  return errs
}

function boundExchangeIds(b: GoldenBindings): string[] {
  const singles = [b.probe, b.beforeRead, b.afterRead, b.victimSetup, b.attackerBaseline, b.privilegedControl,
    b.capabilityUnlockBefore, b.capabilityUnlockAfter, b.privilegedRead, b.binding, b.selfRead, b.validControl]
  return [...singles, ...(b.anon ?? []), ...(b.controls ?? []), ...(b.transcript ?? []), ...(b.invalidBurst ?? [])]
    .filter((x): x is string => typeof x === 'string')
}

// ---------------------------------------------------------------------------------------------
// Kernel replay
// ---------------------------------------------------------------------------------------------

export interface GoldenVerdict {
  readonly id: string
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly probeTransport: ProtocolTransport
  readonly graphIntegrityOk: boolean
}

function toOracleExchange(f: GoldenFixture, x: GoldenExchange): TenancyCanaryExchange {
  const p = x.persona ? f.personas.find(pp => pp.handle === x.persona) : undefined
  return {
    exchangeId: x.id, seq: x.seq, origin: f.origin, method: x.method, path: x.path,
    // The host always records the request header plane (empty when the fixture lists none): an unrecorded one never binds.
    requestHeaders: x.requestHeaders ?? {},
    ...(x.requestBody !== undefined ? { requestBody: x.requestBody } : {}),
    status: x.status,
    ...(x.responseHeaders ? { responseHeaders: x.responseHeaders } : {}),
    // The host always records the raw body text beside its decoded JSON (a pre-parsed record alone reads as lossy).
    ...(x.responseBody !== undefined || x.responseJson !== undefined
      ? { responseBody: x.responseBody ?? JSON.stringify(x.responseJson) }
      : {}),
    ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

/**
 * Committed fixture JSON never carries credentials: the host broker holds one opaque session per persona. A credential
 * header recorded on the exchange (credential-mismatch variants) is the host-observed session and always wins — the
 * synthetic per-persona session is only the default, never an overwrite that would erase a recorded mismatch.
 */
const CREDENTIAL_HEADER_RE = /^(?:authorization|cookie)$/i
const withSessionHeader = (x: GoldenExchange): Readonly<Record<string, string>> => {
  const recorded = x.requestHeaders ?? {}
  if (!x.persona || Object.keys(recorded).some(k => CREDENTIAL_HEADER_RE.test(k))) return { ...recorded }
  return { ...recorded, authorization: `Bearer session-${x.persona}` }
}

/** One fixture exchange as the host records it: seq-ordered host seq/clock, session header, raw custody bodies. */
interface HostRecordedFixtureExchange {
  readonly x: GoldenExchange
  readonly seq: number
  readonly timestampMs: number
  readonly persona: GoldenPersona | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | null
  readonly rawResponseBody: string | null
}

function hostRecordedExchanges(f: GoldenFixture): HostRecordedFixtureExchange[] {
  return [...f.exchanges].sort((a, c) => a.seq - c.seq).map((x, i) => ({
    x, seq: i + 1, timestampMs: (i + 1) * 10, persona: x.persona ? f.personas.find(p => p.handle === x.persona) : undefined,
    requestHeaders: withSessionHeader(x), rawRequestBody: x.requestBody !== undefined ? JSON.stringify(x.requestBody) : null,
    rawResponseBody: x.responseBody ?? (x.responseJson !== undefined ? JSON.stringify(x.responseJson) : null),
  }))
}

const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'uid', 'objectid', 'nodeid'])

/**
 * Host-derived object identity of a mint: the single primary id carried by the response object(s) whose own scalar
 * fields hold the canary. Ambiguous or absent identity yields `null` so the oracle fails closed (never the claim's id).
 */
function mintObjectId(rawResponseBody: string | null | undefined, canary: string): string | null {
  const ids = new Set<string>()
  // Committed fixture JSON is finite and acyclic: the walk visits every node.
  const walk = (node: unknown): void => {
    if (node === null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node) walk(x); return }
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.some(([, v]) => typeof v === 'string' && v.includes(canary))) {
      for (const [k, v] of entries) {
        const primary = PRIMARY_ID_KEYS.has(k.toLowerCase().replace(/[_-]+/g, ''))
        if (primary && (typeof v === 'string' || typeof v === 'number')) ids.add(String(v))
      }
    }
    for (const [, v] of entries) walk(v)
  }
  walk(parseJsonSafe(rawResponseBody))
  return ids.size === 1 ? [...ids][0]! : null
}

/** Every host-recorded exchange as a kernel `EvidenceFactGraph` input plus the host-minted canaries (K2a / K4). */
function fixtureEvidenceGraph(f: GoldenFixture, all: readonly HostRecordedFixtureExchange[]): EvidenceFactGraph {
  const byId = new Map(all.map(e => [e.x.id, e]))
  return buildEvidenceFactGraph({
    exchanges: all.map((e): RawFactExchangeInput => {
      const reqJson = parseJsonSafe(e.rawRequestBody)
      const resJson = parseJsonSafe(e.rawResponseBody)
      return {
        exchangeId: e.x.id, seq: e.seq, timestampMs: e.timestampMs, origin: f.origin, method: e.x.method, pathAndQuery: e.x.path,
        actorPersona: e.x.persona, tenant: e.persona?.tenant ?? null, role: e.persona?.role ?? null, status: e.x.status,
        requestHeaders: e.requestHeaders, requestBody: e.rawRequestBody, ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
        responseHeaders: { ...e.x.responseHeaders }, responseBody: e.rawResponseBody,
        ...(resJson !== undefined ? { responseJson: resJson } : {}),
      }
    }),
    mintedCanaries: (f.bindings.mintLedger ?? []).map((m): MintedCanaryInput => ({
      value: m.canary, tenant: m.ownerTenant, persona: m.ownerPersona, mintExchangeId: m.mintedInExchangeId ?? null,
      mintSeq: m.mintedSeq === undefined ? null : (all.find(e => e.x.seq === m.mintedSeq)?.seq ?? -1),
      objectId: m.mintedInExchangeId ? mintObjectId(byId.get(m.mintedInExchangeId)?.rawResponseBody, m.canary) : null,
    })),
  })
}

function toRbacExchange(f: GoldenFixture, e: HostRecordedFixtureExchange): IntraTenantRbacExchange {
  const reqJson = parseJsonSafe(e.rawRequestBody)
  const resJson = parseJsonSafe(e.rawResponseBody)
  return {
    exchangeId: e.x.id, seq: e.seq, origin: f.origin, method: e.x.method, path: e.x.path, requestHeaders: e.requestHeaders,
    ...(e.rawRequestBody !== null ? { requestBody: reqJson ?? e.rawRequestBody } : {}), status: e.x.status,
    responseHeaders: { ...e.x.responseHeaders }, ...(e.rawResponseBody !== null ? { responseBody: e.rawResponseBody } : {}),
    ...(resJson !== undefined ? { responseJson: resJson } : {}),
    actorPersona: e.x.persona, actorTenant: e.persona?.tenant ?? null, actorRole: e.persona?.role ?? null,
  }
}

const toAntiAbuseExchange = (f: GoldenFixture, e: HostRecordedFixtureExchange): AntiAbuseExchange => ({
  exchangeId: e.x.id, seq: e.seq, origin: f.origin, method: e.x.method, pathAndQuery: e.x.path, status: e.x.status,
  timestampMs: e.timestampMs, latencyMs: null, requestHeaders: e.requestHeaders, requestBody: e.rawRequestBody,
  responseHeaders: { ...e.x.responseHeaders }, responseBody: e.rawResponseBody,
})

/** Kernel replay options: `authCustody` replaces the fixture's own login custody (`null` = the host bound none). */
export interface GoldenReplayOptions {
  readonly authCustody?: ObservedAuthCustodyFacts | null
}

/**
 * Replay one v11 fixture (K2a / K3 / K4 / M6b) straight into its pure synchronous kernel oracle over the host-recorded
 * transcript: actor / tenant / role come from the fixture personas, the K4 credential owner is the self-read actor, the
 * K2a / K4 mint object identity is host-derived from the mint response and an `@probe` premise binds the probe's
 * decoded operation key. Every exchange is in the transcript (never a binding-selected subset).
 */
function replayV11Fixture(
  f: GoldenFixture, kernel: BoundKernel, opts: GoldenReplayOptions,
): { readonly confirmed: boolean; readonly rejectedBy: string | null } {
  const b = f.bindings
  const all = hostRecordedExchanges(f)
  const byId = new Map(all.map(e => [e.x.id, e]))
  if (f.oracle === 'field_scope_rls') {
    return kernel.evaluateFieldScopeRls({
      graph: fixtureEvidenceGraph(f, all),
      claim: {
        canary: b.victimCanary ?? '', objectId: b.objectId ?? '', fieldPath: b.fieldPath ?? '',
        privilegedExchangeId: b.privilegedRead ?? '', witnessExchangeId: b.probe,
      },
    })
  }
  if (f.oracle === 'identity_binding') {
    const selfReadExchangeId = b.selfRead ?? b.probe
    return kernel.evaluateIdentityBindingOracle({
      graph: fixtureEvidenceGraph(f, all),
      claim: {
        canary: b.victimCanary ?? '', attackerPrincipal: b.attacker ?? '', victimPrincipal: b.victim ?? '',
        credentialOwner: byId.get(selfReadExchangeId)?.x.persona ?? '', bindingExchangeId: b.binding ?? '', selfReadExchangeId,
        idpIssuance: { kind: 'unbound', reason: 'golden corpus fixtures bind no lab IdP' },
        ...(b.victimIdentifiers ? { victimIdentifiers: b.victimIdentifiers } : {}),
      },
    })
  }
  if (f.oracle === 'anti_abuse_parity') {
    const burst = (b.invalidBurst ?? []).map(id => {
      const e = byId.get(id)
      if (!e) throw new Error(`fixture ${f.id}: invalid-burst exchange ${id} missing`)
      return toAntiAbuseExchange(f, e)
    })
    const control = b.validControl ? byId.get(b.validControl) : undefined
    const authCustody = opts.authCustody !== undefined ? opts.authCustody : (fixtureAuthCustody(f) ?? null)
    return assertSynchronousVerdict(evaluateAntiAbuseParity({
      invalidBurst: burst, validControl: control ? toAntiAbuseExchange(f, control) : null, authCustody,
    }), 'golden.evaluateAntiAbuseParity')
  }
  const rbac = all.map(e => toRbacExchange(f, e))
  const rbacById = new Map(rbac.map(x => [x.exchangeId, x]))
  const one = (id: string | undefined) => (id ? rbacById.get(id) : undefined)
  const many = (ids: readonly string[] | undefined) => (ids ?? []).flatMap(id => rbacById.get(id) ?? [])
  const probe = one(b.probe)
  if (!probe) throw new Error(`fixture ${f.id}: probe exchange ${b.probe} missing`)
  const probeOp = decodeProtocolRequest({
    origin: f.origin, method: probe.method, path: probe.path, headers: probe.requestHeaders ?? {},
    ...(byId.get(b.probe)?.rawRequestBody != null ? { body: byId.get(b.probe)!.rawRequestBody! } : {}),
  }).operationKey
  const premise = b.premise ? (b.premise.operationKey === '@probe' ? { ...b.premise, operationKey: probeOp } : b.premise) : null
  const opt = <K extends string>(k: K, v: IntraTenantRbacExchange | undefined): Partial<Record<K, IntraTenantRbacExchange>> =>
    (v ? { [k]: v } as Record<K, IntraTenantRbacExchange> : {})
  return kernel.evaluateIntraTenantRbac({
    probeExchange: probe, premise: premise?.operationKey === probeOp ? premise : null,
    ...opt('privilegedControlExchange', one(b.privilegedControl)),
    ...opt('beforeReadExchange', one(b.beforeRead)), ...opt('afterReadExchange', one(b.afterRead)),
    ...opt('capabilityUnlockBeforeExchange', one(b.capabilityUnlockBefore)),
    ...opt('capabilityUnlockAfterExchange', one(b.capabilityUnlockAfter)),
    ...(b.targetTenant ? { targetTenant: b.targetTenant } : {}),
    ...(b.readbackMarker ? { readbackMarker: b.readbackMarker } : {}), ...(b.readbackField ? { readbackField: b.readbackField } : {}),
    controlExchanges: many(b.controls), anonExchanges: many(b.anon), transcript: rbac.filter(x => x !== probe),
  })
}

/** The fixture's `own_fk_differential` witness over its recorded exchanges (`undefined`: none bound; unknown id throws). */
function ownFkWitnessOf(
  f: GoldenFixture,
  b: GoldenBindings,
  get: (id: string | undefined) => TenancyCanaryExchange | undefined,
): TenancyCanaryInput['secondaryFkAttachWitness'] {
  const w = b.ownFkWitness
  if (w === undefined) return undefined
  const need = (id: string): TenancyCanaryExchange => {
    const x = get(id)
    if (!x) throw new Error(`fixture ${f.id}: ownFkWitness exchange ${id} missing`)
    return x
  }
  const arm = (a: GoldenOwnWrite) => ({ exchange: need(a.exchange), canary: a.canary })
  return {
    kind: 'own_fk_differential',
    ownFkId: w.ownFkId,
    ownWrites: [arm(w.ownWrites[0]), arm(w.ownWrites[1])],
    controlAfterRead: need(w.controlAfterRead),
  }
}

/** Replay one fixture through the kernel facade (pure, synchronous, no LLM / network / host adjudicator). */
export function replayFixture(f: GoldenFixture, kernel: BoundKernel = createKernel(), opts: GoldenReplayOptions = {}): GoldenVerdict {
  const byId = new Map(f.exchanges.map(x => [x.id, toOracleExchange(f, x)]))
  const get = (id: string | undefined) => (id === undefined ? undefined : byId.get(id))
  const many = (ids: readonly string[] | undefined) => (ids ?? []).map(id => byId.get(id)).filter(x => x !== undefined)
  const b = f.bindings
  const probe = byId.get(b.probe)
  if (!probe) throw new Error(`fixture ${f.id}: probe exchange ${b.probe} missing`)
  const sorted = [...f.exchanges].sort((a, c) => a.seq - c.seq)
  const graph = buildEvidenceFactGraph({ exchanges: sorted.map(x => {
    const p = x.persona ? f.personas.find(pp => pp.handle === x.persona) : undefined
    return {
      exchangeId: x.id, seq: x.seq, origin: f.origin, method: x.method, pathAndQuery: x.path, actorPersona: p?.handle ?? null,
      tenant: p?.tenant ?? null, role: p?.role ?? null, status: x.status, requestHeaders: x.requestHeaders ?? null,
      ...(x.requestBody !== undefined ? { requestJson: x.requestBody } : {}),
      ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
      ...(x.responseBody !== undefined ? { responseBody: x.responseBody } : {}),
    }
  }) })
  const probeTransport = graph.exchangesById.get(b.probe)?.transport ?? 'rest'
  const opt = <K extends string, V>(k: K, v: V | undefined): Partial<Record<K, V>> => (v === undefined ? {} : { [k]: v } as Record<K, V>)
  if (V11_ORACLES.has(f.oracle)) {
    const out = replayV11Fixture(f, kernel, opts)
    return { id: f.id, confirmed: out.confirmed, rejectedBy: out.rejectedBy, probeTransport, graphIntegrityOk: graph.integrity.ok }
  }
  if (f.oracle === 'tenancy_canary') {
    const input: TenancyCanaryInput = {
      mode: b.mode ?? 'read', victimCanary: b.victimCanary ?? '', hostMintLedger: b.mintLedger ?? [],
      ...opt('mutationCanary', b.mutationCanary), ...opt('secondaryFkField', b.secondaryFkField),
      ...opt('victimSetupExchange', get(b.victimSetup)), ...opt('attackerBaselineExchange', get(b.attackerBaseline)),
      ...opt('beforeReadExchange', get(b.beforeRead)), ...opt('afterReadExchange', get(b.afterRead)),
      probeExchange: probe, anonExchanges: many(b.anon), controlExchanges: many(b.controls), transcript: many(b.transcript),
      priorRunGrants: [], // golden transcripts carry no run-wide sibling log
      ...opt('secondaryFkAttachWitness', ownFkWitnessOf(f, b, get)),
    }
    const v = kernel.evaluateTenancyCanary(input)
    return { id: f.id, confirmed: v.confirmed, rejectedBy: v.rejectedBy, probeTransport, graphIntegrityOk: graph.integrity.ok }
  }
  throw new Error(`fixture ${f.id}: oracle ${f.oracle} has no replay route`)
}

export const expectedKernelTransport = (t: LedgerTransport): ProtocolTransport => KERNEL_TRANSPORT[t]

// ---------------------------------------------------------------------------------------------
// Ceiling vs realized summary
// ---------------------------------------------------------------------------------------------

export interface LedgerStatusRow {
  readonly family: LedgerFamily
  readonly entries: number
  readonly existing: number
  readonly phase1: number
  readonly phase2: number
  readonly phase3: number
  readonly fixtures: number
  readonly realized: number
}

export interface LedgerStatus {
  readonly rows: readonly LedgerStatusRow[]
  /** Cumulative predicted ceilings: archetypes confirmable once Move N lands (`kernelReady` = `existing` today). */
  readonly ceilings: { readonly kernelReady: number; readonly phase1: number; readonly phase2: number; readonly phase3: number }
  readonly tpFixtures: number
  readonly tpRealized: number
  readonly fpFixtures: number
  readonly fpConfirmed: number
  /** TP fixtures whose kernel verdict differs from `expectedCurrentConfirm` (promotion prompts / regressions). */
  readonly drift: readonly { readonly id: string; readonly expected: boolean; readonly actual: boolean }[]
}

export function summarizeLedger(ledger: StageBitmaskLedger, fixtures: readonly GoldenFixture[], verdicts: readonly GoldenVerdict[]): LedgerStatus {
  const vById = new Map(verdicts.map(v => [v.id, v]))
  const rows = (Object.keys(FAMILY_SPECS) as LedgerFamily[]).map(family => {
    const es = ledger.entries.filter(e => e.family === family)
    const tps = fixtures.filter(f => f.side === 'tp' && es.some(e => e.id === f.archetype))
    return {
      family, entries: es.length, existing: es.filter(e => e.requiredPrimitive === 'existing').length,
      phase1: es.filter(e => e.targetPhase === 1).length, phase2: es.filter(e => e.targetPhase === 2).length,
      phase3: es.filter(e => e.targetPhase === 3).length, fixtures: tps.length,
      realized: tps.filter(f => vById.get(f.id)?.confirmed === true).length,
    }
  })
  const upTo = (n: TargetPhase) => ledger.entries.filter(e => e.targetPhase <= n).length
  const tps = fixtures.filter(f => f.side === 'tp')
  const fps = fixtures.filter(f => f.side === 'fp')
  return {
    rows,
    ceilings: { kernelReady: ledger.entries.filter(e => e.requiredPrimitive === 'existing').length, phase1: upTo(1), phase2: upTo(2), phase3: upTo(3) },
    tpFixtures: tps.length, tpRealized: tps.filter(f => vById.get(f.id)?.confirmed === true).length,
    fpFixtures: fps.length, fpConfirmed: fps.filter(f => vById.get(f.id)?.confirmed === true).length,
    drift: tps.flatMap(f => {
      const actual = vById.get(f.id)?.confirmed === true
      return actual === f.expectedCurrentConfirm ? [] : [{ id: f.id, expected: f.expectedCurrentConfirm, actual }]
    }),
  }
}

// ---------------------------------------------------------------------------------------------
// Generic-vocabulary lint (zero target-app identifiers)
// ---------------------------------------------------------------------------------------------

/**
 * Every alphabetic word (>= 3 letters, camelCase/snake/kebab split) in the corpus must come from this generic
 * multi-tenant SaaS vocabulary. An allowlist (not a denylist) so no product or repo name ever needs to be
 * written down to be refused.
 */
export const GENERIC_VOCABULARY: ReadonlySet<string> = new Set((
  // structure / schema
  'version legend entries entry family transport severity blocking stages target phase required primitive has fixture fixtures ' +
  'side twin description oracle expected current confirm origin personas persona handle tenant role exchanges exchange seq ' +
  'method path status request response headers header body json bindings probe anon controls control transcript before after ' +
  'read write delete mode victim canary mutation secondary field setup attacker baseline mint ledger owner purpose minted ' +
  'premise kind host verified operation key effect changed privileged capability unlock readback marker guard pattern scope ' +
  'file line symbol schema ref annotation archetype get post put patch content type application text plain ' +
  'custody targets principals namespaces ' +
  // stage / primitive legend words
  'surface discovery principal provisioning lead synthesis shaping kernel confirmation report attribution existing confirms ' +
  'today transports envelope binding relation attachment projection hierarchy step dominance dual anti abuse rate limit parity ' +
  'witness move unlock unlocks blocks blocked across without with and the for from via into own other foreign under over not ' +
  'only same new old one two all any per when that this its are is was be as on of to in at by or no an a ' +
  // families
  'nested connect weak permission bfla graphql field rls demotion factor two mfa abuse ' +
  // generic SaaS entities / routes / fields
  'api trpc actions action org orgs workspace workspaces project projects document documents item items task tasks team teams ' +
  'member members membership memberships user users account accounts settings setting invite invites invitation invitations ' +
  'token tokens session sessions auth oauth callback state link linking linked provider identity identities login logout ' +
  'password reset email verify verification code codes otp totp disable enable enabled disabled security billing plan audit ' +
  'log logs export exports key keys rotate list create update query data result results errors error message extensions ' +
  'unauthenticated forbidden unauthorized not found authentication denied required title name note notes secret private public ' +
  'visibility viewer admin editor guest returning select comment comments attach attachments label labels tag tags file files ' +
  'share shares grant grants role roles next redirect location cookie bearer authorization accept rsc router state tree ' +
  'tenancy rbac intra cross bola idor write reads writes deletes deleted created updated success true false null ' +
  'nested link unlink connected disconnected policy policies limit limits attempts attempt reset otp recovery redeem ' +
  'invite accepted accept pending expired reuse reused replay replayed signup sign up in out callback merge merged ' +
  'demote demoted promote promoted superior subject level step elevated amr fresh stale requires require ' +
  'brute force throttle throttled lockout counter many repeated burst parity missing absent present ' +
  'graph envelope codec server slot fk alpha beta core existing done open closed draft archived ' +
  'report reports invoice invoices payment payments webhook webhooks domain domains integration integrations ' +
  'owned belongs belonging attaches attached attaching exposes exposed leaks leak reveals denies deny correctly rejects ' +
  'reject returns return hardened fixed clean leaky scoped checks check enforces enforce restricts restrict ignores ignore ' +
  'cannot can still also then while whose which who where what without within each every both between ' +
  'unchanged changes change keeps keep instead because since after before mirrors mirror twin ' +
  // transcript / legend prose
  'another app assignee authorize batched bound build caller challenge charset claim completes component creates critical ' +
  'defining demotes disables display empty enumerated envelopes escalation filtered finding formed generic high http ' +
  'initiated invalid invited invitee invoking issued join joins kovo links low mechanism medium mismatch never nothing organization ' +
  'payload persistence queries reached redeemed redeems regenerate rejected rename renames resolver resolves rest reverify ' +
  'revoke route seed seeded send shows start stays string swap switch table terminal terminals test through typed ' +
  'unverified utf variables well whitebox src ' +
  // v11 K2a field mask / K3 lattice / K4 identity binding / anti-abuse parity transcript prose
  'applies asserting binds claims correct credentials crossing decrements denials distinct down exactly fail fifteen five flow ' +
  'identifiers joined leave like mask masked masks object observed passwords ratelimit redacted redacts refuses remaining retry ' +
  'self submits throttles too uniformly valid verifies window wrong yet zero ' +
  'actor atom bogus grantor hijack leaf leaves recipient ' +
  // synthetic id prefixes
  'doc prj proj itm inv mem usr gql rcp'
).split(/\s+/).filter(Boolean))

const WORD_SPLIT_RE = /[^A-Za-z]+/
/** Host-minted canary / id hex runs carry no words; drop them before splitting so `a9c1e` never reads as text. */
const HEX_RUN_RE = /(?<![A-Za-z])[0-9a-f]*[0-9][0-9a-f]*(?![A-Za-z])/gi
const splitWords = (s: string): string[] =>
  s.replace(/([a-z])([A-Z])/g, '$1 $2').replace(HEX_RUN_RE, ' ').split(WORD_SPLIT_RE).map(w => w.toLowerCase()).filter(w => w.length >= 3)

/** Returns every non-generic word found in any JSON key or string value (empty = clean). */
export function findNonGenericWords(value: unknown, vocabulary: ReadonlySet<string> = GENERIC_VOCABULARY): string[] {
  const bad = new Set<string>()
  const visit = (v: unknown): void => {
    if (typeof v === 'string') { for (const w of splitWords(v)) if (!vocabulary.has(w)) bad.add(w); return }
    if (Array.isArray(v)) { for (const x of v) visit(x); return }
    if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { visit(k); visit(x) }
  }
  visit(value)
  return [...bad].sort()
}
