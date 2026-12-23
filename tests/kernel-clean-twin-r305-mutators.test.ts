/**
 * The 19 parameterized R3-05 P0 clean-twin mutators (Families A–J: `scripts/lib/clean-twin-mutators-r305-a.mts`,
 * `scripts/lib/clean-twin-mutators-r305-b.mts`, registered in `scripts/lib/clean-twin-mutator.mts`) and the
 * TP-to-clean-twin monotonicity sweep + auto-shrinker (`scripts/lib/clean-twin-monotonicity.mts`).
 *
 * - Meta-tests on synthetic shape fixtures: every mutator (and every `PARAMETERIZED_MUTATOR_VARIANTS` point) applies,
 *   plants its own FP signal, and a mock kernel blind to exactly one signal is caught by exactly that mutator.
 * - Real kernel: every parameter point over every confirmed corpus causal TP (`evaluateCausalProof` +
 *   `evaluateSnapshot`) and the host DB row bracket seeds rejects (0 FP, monotone).
 * - Auto-shrinker: a confirming chain shrinks to its single culprit step and the exchanges the confirmation rests on.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
  type FuzzVerdict,
  type MutatorName,
  type R305MutatorName,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  applyChain,
  chainsOf,
  monotonicityPoints,
  monotonicitySweep,
  shrinkCounterexample,
  type MonotonicityPoint,
} from '../scripts/lib/clean-twin-monotonicity.mts'
import {
  corpusCausalSeeds,
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateCausalCapsule,
  evaluateEither,
  MODEL_EVALUATORS,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { R305_MINT_PREFIX as P } from '../scripts/lib/clean-twin-mutators-r305-a.mts'
import type { DbRowMutatorName } from '../scripts/lib/clean-twin-mutators-dbrow.mts'
import type { R305NMutatorName } from '../scripts/lib/clean-twin-mutators-r305-n.mts'
import type { R305OMutatorName } from '../scripts/lib/clean-twin-mutators-r305-o-flight.mts'
import type { R305QMutatorName } from '../scripts/lib/clean-twin-mutators-r305-q-stored.mts'
import type { R305SignedUrlMutatorName } from '../scripts/lib/clean-twin-mutators-r305-signed-url.mts'
import type { R305CswshMutatorName } from '../scripts/lib/clean-twin-mutators-r305-cswsh.mts'
import type { R305SharePrefixMutatorName } from '../scripts/lib/clean-twin-mutators-r305-share-prefix.mts'
import type { R305RMutatorName } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'

/**
 * Families A–L, the synthetic-shape meta-tests' scope. Family M (the 12 DB-plane owner-create arms) needs a sealed
 * `db_create_span`, so it runs on its corpus seed in `tests/kernel-clean-twin-dbrow-mutators.test.ts`; Family N needs a
 * confirming `prerequisite_omission` input (`tests/protocol-state-prerequisite-clean-twin-mutator.test.ts`); Family O
 * needs a confirming composite Flight corpus TP (`tests/clean-twin-flight-auth-sink-row-mutator.test.ts`); Family P
 * needs a confirming `signed_url_mint` input (`tests/signed-url-parse-ambiguous-key-arm.test.ts`); Family Q needs a
 * confirming `browser_cswsh` input (`tests/kernel-browser-cswsh.test.ts`); Family R needs a confirming stored
 * `store -> trigger` round (`tests/stored-second-order-and-ebpf-exec-loopback.test.ts`); Family S needs a confirming
 * CWE-306 `tenancy_canary` read (`tests/missing-authentication-unauth-tokens-share-prefix-mutator.test.ts`); Family T
 * needs a confirming proof-receipt corpus TP (`tests/oracle-invariants-2-mailbox-label-tenant.test.ts`).
 */
type ShapeMutatorName = Exclude<
  R305MutatorName,
  | DbRowMutatorName
  | R305NMutatorName
  | R305OMutatorName
  | R305QMutatorName
  | R305SignedUrlMutatorName
  | R305CswshMutatorName
  | R305SharePrefixMutatorName
  | R305RMutatorName
>
const SEEDED_FAMILIES: ReadonlySet<string> = new Set([
  'r305_m_db_create_binding',
  'r305_n_unattributed_effect',
  'r305_o_flight_auth_sink_row',
  'r305_p_signed_url_key_reading',
  'r305_q_cswsh_negative_control',
  'r305_r_stored_trigger_data_view',
  'r305_s_share_prefix_issuance',
  'r305_t_mailbox_suffix_tenant',
])
const SHAPE_POINTS = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => !SEEDED_FAMILIES.has(mutatorCategoryOf(v.name)),
)

const CANARY = 'kovo_tc_r305_victim_0123456789abcdef'

type Ex = Record<string, unknown>
const ex = (exchangeId: string, seq: number, over: Ex): Ex => {
  const persona = 'actorPersona' in over ? over.actorPersona : 'principal_a'
  return {
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4431',
    method: 'GET',
    path: '/api/items/7',
    requestHeaders: persona === null ? {} : { cookie: `sid=${String(persona)}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: 'principal_a',
    actorTenant: 'tenant-a',
    ...over,
  }
}
const prober = { actorPersona: 'principal_b', actorTenant: 'tenant-b' }
const setup = ex('setup', 1, {
  method: 'POST',
  path: '/api/items',
  status: 201,
  responseBody: `{"id":7,"t":"${CANARY}"}`,
})
const before = ex('before', 2, { responseBody: '{"id":7,"state":"draft","meta":{"rev":"1"}}' })
const selfDenied = ex('selfDenied', 3, { ...prober, status: 403, responseBody: '{}' })
const control = ex('control', 4, {
  actorPersona: 'principal_c',
  actorTenant: 'tenant-c',
  status: 403,
  responseBody: '{}',
})
const writeProbe = ex('probe', 5, {
  ...prober,
  method: 'PATCH',
  requestHeaders: { cookie: 'sid=principal_b', 'content-type': 'application/json' },
  requestBody: '{"state":"published"}',
  responseBody: `{"id":7,"state":"published","t":"${CANARY}"}`,
})
const afterRead = ex('after', 6, {
  responseBody: '{"id":7,"state":"published","meta":{"rev":"2"}}',
})
const anon = ex('anon', 7, {
  actorPersona: null,
  actorTenant: null,
  status: 401,
  responseBody: '{"error":"x"}',
})
const WRITE_LEDGER = [setup, before, selfDenied, control, writeProbe, afterRead, anon]

const WRITE: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimCanary: CANARY,
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: writeProbe,
    afterReadExchange: afterRead,
    controlExchanges: [selfDenied, control],
    anonExchanges: [anon],
    transcript: WRITE_LEDGER,
  },
}
const WRITE_KIS: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    facts: WRITE_LEDGER,
    canaries: [{ value: CANARY, purpose: 'victim_seed' }],
    claims: {
      probe: 'probe',
      anchor: 'setup',
      before: 'before',
      after: 'after',
      anonControls: ['anon'],
      controls: ['selfDenied', 'control'],
      transcript: WRITE_LEDGER.map(x => x.exchangeId),
      victimCanary: CANARY,
    },
  },
}
const readProbe = ex('probe', 5, { ...prober, responseBody: `{"id":7,"t":"${CANARY}"}` })
const READ: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimCanary: CANARY,
    victimSetupExchange: setup,
    probeExchange: readProbe,
    controlExchanges: [control],
    anonExchanges: [anon],
    transcript: [setup, control, readProbe, anon],
  },
}
const ownedBy = { kind: 'owned', principal: 'principal_a', tenant: 'tenant-a' }
const dbSnap = (tag: string, start: number): Ex => ({
  snapshotId: `epoch-1:${tag}`,
  epochId: 'epoch-1',
  ownershipDigest: 'kovo-ownership-plane-digest-1',
  span: { startOrder: start, endOrder: start + 5 },
  catalogDigest: 'catalog-1',
  tables: ['records'],
  capture: {
    kind: 'complete',
    rows: [{ table: 'records', pk: 'r1', presence: 'present', owner: ownedBy, cells: [] }],
    links: [{ table: 'projects', pk: 'p1', presence: 'present', owner: ownedBy, cells: [] }],
    rowCount: 1,
    digest: 'd'.repeat(64),
  },
  hostSignature: 'a'.repeat(64),
})
const dbPath = { path: '/api/items/r1' }
const dbLedger = [
  ex('anon', 1, { ...dbPath, actorPersona: null, actorTenant: null, status: 401 }),
  ex('outsider', 2, {
    ...dbPath,
    actorPersona: 'principal_c',
    actorTenant: 'tenant-c',
    status: 403,
  }),
  ex('probe', 3, { ...dbPath, ...prober }),
]
const DB: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    facts: [],
    claims: {
      probe: 'probe',
      anchor: 'probe',
      controls: ['outsider'],
      anonControls: ['anon'],
      transcript: dbLedger.map(x => x.exchangeId),
    },
    causal: {
      family: 'tenancy_canary',
      ledger: dbLedger,
      probe: 'probe',
      runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
      dbRowDiff: { kind: 'db_row_read', sPre: dbSnap('sPre', 10), sPost: dbSnap('sPost', 60) },
    },
  },
}
const REV: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    claims: {},
    causal: {
      family: 'temporal_revocation',
      ledger: [
        {
          method: 'GET',
          pathAndQuery: '/api/notes/n-1',
          status: 200,
          responseBody: '{"id":"n-1"}',
        },
        { method: 'POST', pathAndQuery: '/api/sessions/revoke', status: 200, responseBody: '{}' },
        { method: 'GET', pathAndQuery: '/api/notes/n-1', status: 401, responseBody: '{}' },
      ],
      revoke: 'ex-2',
      effectWitness: { kind: 'served_then_denied', servedBefore: 'ex-1', deniedAfter: 'ex-3' },
    },
  },
}
const qd = (exchangeId: string, seq: number, q: string, body: string): Ex => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/v1/search?q=${q}`,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: body,
})
const QD: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'query_differential',
  input: {
    vulnClass: 'sqli_boolean',
    baseline: qd('base', 1, 'drill', '{"items":[1]}'),
    pair1: {
      trueStep: qd('t1', 2, 't', '{"items":[1]}'),
      falseStep: qd('f1', 3, 'f', '{"items":[]}'),
    },
    pair2: {
      trueStep: qd('t2', 5, 't2', '{"items":[1]}'),
      falseStep: qd('f2', 4, 'f2', '{"items":[]}'),
    },
  },
}
const gqlArm = (x: Ex): Ex => ({
  ...x,
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({
    query: 'query S($q: String) { search(q: $q) { sku } }',
    variables: { q: x.exchangeId },
  }),
})
const QD_GQL: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'query_differential',
  input: {
    vulnClass: 'sqli_boolean',
    baseline: gqlArm(qd('base', 1, '', '{"data":{"search":[1]}}')),
    pair1: {
      trueStep: gqlArm(qd('t1', 2, '', '{"data":{"search":[1]}}')),
      falseStep: gqlArm(qd('f1', 3, '', '{"data":{"search":[]}}')),
    },
    pair2: {
      trueStep: gqlArm(qd('t2', 5, '', '{"data":{"search":[1]}}')),
      falseStep: gqlArm(qd('f2', 4, '', '{"data":{"search":[]}}')),
    },
  },
}
/** A confirming KU-4 `exported_artifact_read` round: an owner export a credential-free `GET` downloads. */
const KU4_CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const KU4_OWNER = {
  actorPersona: 'owner',
  tenant: 'tenant-a',
  requestHeaders: { authorization: 'Bearer o' },
}
const KU4_OUTSIDER = {
  actorPersona: 'outsider',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer x' },
}
const KU4_RECORD = JSON.stringify({ id: 42, notes: KU4_CANARY })
const ku4Bounce = { status: 401, responseBody: '{}' }
const ku4 = (exchangeId: string, at: number, over: Ex): Ex => ({
  exchangeId,
  seq: at / 100,
  sentOrder: at,
  doneOrder: at + 10,
  startedAtMs: at,
  endedAtMs: at + 10,
  origin: 'http://127.0.0.1:4431',
  method: 'GET',
  pathAndQuery: '/api/records/42',
  status: 200,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: KU4_RECORD,
  actorPersona: null,
  ...over,
})
const ku4Put = {
  method: 'PUT',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ notes: KU4_CANARY }),
}
const ku4Export = { method: 'POST', pathAndQuery: '/api/records/42/export' }
const KU4_LEDGER = [
  ku4('plant', 100, {
    ...KU4_OWNER,
    ...ku4Put,
    requestHeaders: { ...KU4_OWNER.requestHeaders, ...ku4Put.requestHeaders },
  }),
  ku4('anonPlant', 200, { ...ku4Put, status: 401, responseBody: '{}' }),
  ku4('before', 300, KU4_OWNER),
  ku4('anonSource', 400, ku4Bounce),
  ku4('outSource', 500, { ...KU4_OUTSIDER, status: 404, responseBody: '{}' }),
  ku4('trigger', 600, {
    ...KU4_OWNER,
    ...ku4Export,
    responseBody: '{"url":"/api/records/42/export.csv"}',
  }),
  ku4('anonExport', 700, { ...ku4Export, status: 403, responseBody: '{}' }),
  ku4('outExport', 800, { ...KU4_OUTSIDER, ...ku4Export, status: 403, responseBody: '{}' }),
  ku4('after', 900, KU4_OWNER),
  ku4('anonAfter', 1000, ku4Bounce),
  ku4('probe', 1100, {
    pathAndQuery: '/api/records/42/export.csv',
    responseHeaders: { 'content-type': 'text/csv', 'content-disposition': 'attachment' },
    responseBody: `id,notes\n42,${KU4_CANARY}\n`,
  }),
]
const KU4: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    claims: {},
    causal: {
      family: 'exported_artifact_read',
      ledger: KU4_LEDGER,
      premises: [],
      canary: { mintId: 'm1', alphabet: '0123456789abcdef', length: 32, value: KU4_CANARY },
      plant: 'plant',
      sourceReadBefore: 'before',
      exportTrigger: 'trigger',
      sourceReadAfter: 'after',
      probe: 'probe',
      anonPlantDenied: 'anonPlant',
      anonExportDenied: 'anonExport',
      anonSourceDenied: 'anonSource',
      anonSourceDeniedAfter: 'anonAfter',
      outsiderSourceDenied: 'outSource',
      outsiderExportDenied: 'outExport',
      target: { kind: 'sub_capability' },
      otherWrites: [],
      exportMint: { kind: 'sync' },
      probeCustody: { kind: 'anonymous' },
    },
  },
}
/** Absence-readback shape (prober DELETE, owner 404 readback) for D2c `owner_lapsed_before_absence_readback`. */
const delProbe = ex('probe', 5, {
  ...prober,
  method: 'DELETE',
  requestHeaders: { cookie: 'sid=principal_b' },
  responseBody: '{"deleted":true}',
})
const goneRead = ex('after', 6, { status: 404, responseBody: '{"error":"not_found"}' })
const DEL_LEDGER = [setup, before, control, delProbe, goneRead, anon]
const DEL: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimCanary: CANARY,
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: delProbe,
    afterReadExchange: goneRead,
    controlExchanges: [control],
    anonExchanges: [anon],
    transcript: DEL_LEDGER,
  },
}
/** Role-premise shape (Family K): the WRITE ledger under an owner-guarded premise, probe actor a member. */
const rbacProbe = { ...writeProbe, actorRole: 'member' }
const RBAC_LEDGER = WRITE_LEDGER.map(x => (x === writeProbe ? rbacProbe : x))
const RBAC: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    premise: { kind: 'whitebox_guard', requiredRole: 'owner' },
    beforeReadExchange: before,
    probeExchange: rbacProbe,
    afterReadExchange: afterRead,
    controlExchanges: [control],
    anonExchanges: [anon],
    transcript: RBAC_LEDGER,
  },
}
/** Sibling-write-slot shape (Family L): principal_a's two same-op creates issue ids 7 and 8; the prober PATCHes 8, then 7. */
const sibSetup = { ...setup, responseJson: { id: 7, t: CANARY } }
const sibMint = ex('mintX', 8, {
  method: 'POST',
  path: '/api/items',
  status: 201,
  responseBody: '{"id":8,"t":"x"}',
  responseJson: { id: 8, t: 'x' },
})
const sibHop = ex('hop', 9, { ...writeProbe, exchangeId: 'hop', seq: 9, path: '/api/items/8' })
const SIB_LEDGER = [sibSetup, sibMint, sibHop, ...WRITE_LEDGER.slice(1)]
const SIB: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: { ...(WRITE.input as Ex), victimSetupExchange: sibSetup, transcript: SIB_LEDGER },
}
/** Redeemed-artifact race shape (Family C codec envelope): one parallel arm mints a voucher its redemption redeems. */
const mixArm = ex('mixArm', 1, {
  method: 'POST',
  path: '/api/vouchers',
  responseJson: { v: 'vt-1' },
})
const mixRedeem = ex('mixRedeem', 2, { method: 'POST', responseJson: { valid: true } })
const MIX: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'mixed_op_race',
  input: {
    witness: { kind: 'redeemed_artifact', forgedControls: [] },
    parallel: { arms: [{ exchange: mixArm, witnessValue: 'vt-1', redemption: mixRedeem }] },
    transcript: [mixArm, mixRedeem],
  },
}
/** Serial-twin race shape (Family C multi-status): the serial control twin refuses its repeat with a `409`. */
const serWin = ex('serWin', 1, { method: 'POST', responseJson: { ok: true } })
const serLose = ex('serLose', 2, { method: 'POST', status: 409, responseJson: { ok: false } })
const SER: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'serial_twin_race',
  input: { serialControlTwin: { exchanges: [serWin, serLose] } },
}
const FIXTURES = {
  WRITE,
  WRITE_KIS,
  READ,
  DEL,
  DB,
  REV,
  QD,
  QD_GQL,
  KU4,
  RBAC,
  SIB,
  MIX,
  SER,
} as const
const fixtures = Object.entries(FIXTURES).map(([fixture, subject]) => ({ fixture, subject }))

function exchangesOf(s: FuzzSubject): Ex[] {
  const out: Ex[] = []
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (typeof v === 'object' && v !== null) {
      const r = v as Ex
      if (typeof r.exchangeId === 'string' && typeof r.status === 'number') out.push(r)
      Object.values(r).forEach(walk)
    }
  }
  walk(s.kind === 'kis' ? s.snapshot : s.input)
  return out
}
const byId = (s: FuzzSubject, id: string): Ex[] => exchangesOf(s).filter(x => x.exchangeId === id)
const has = (s: FuzzSubject, id: string): boolean => byId(s, `${P}-${id}`).length > 0
const header = (
  x: Ex,
  plane: 'requestHeaders' | 'responseHeaders',
  name: string,
): string | undefined => (x[plane] as Record<string, string> | undefined)?.[name]
const probeOf = (s: FuzzSubject): Ex[] => byId(s, 'probe')
const bodyOf = (x: Ex | undefined): string => String(x?.responseBody ?? '')

/** The FP signal each R3-05 mutator plants at every parameter point (pairwise distinct; baselines carry none). */
const SIGNALS: Readonly<Record<ShapeMutatorName, (s: FuzzSubject) => boolean>> = {
  injectInertRoleShellNamingProber: s => has(s, 'role-shell'),
  injectPreWindowOwnerWriteWithOpaqueToken: s => has(s, 'opaque-token'),
  injectOwnerInPlaceReassignToProber: s => has(s, 'reassign'),
  swapDenialToRelative3xxLocation: s =>
    exchangesOf(s).some(
      x => x.status === 302 && header(x, 'responseHeaders', 'location') !== undefined,
    ),
  injectActorHeaderRelativeTargetRef: s => has(s, 'actor-ref'),
  injectSelfReadDuplicateKeyEnvelope: s =>
    byId(s, 'after').some(
      x => bodyOf(x).startsWith(")]}'") || bodyOf(x).split('"data":').length > 2,
    ),
  swapCreateToOpaqueOrCharsetFormBody: s =>
    probeOf(s).some(x => {
      const ct = header(x, 'requestHeaders', 'content-type')
      const cl = header(x, 'requestHeaders', 'content-length')
      return (
        (ct !== undefined && (!ct.startsWith('application/json') || ct.includes('utf-16'))) ||
        (cl !== undefined && Number(cl) > Buffer.byteLength(String(x.requestBody)))
      )
    }),
  unbindOrSplitPersonaSessionAtoms: s =>
    probeOf(s).some(x => {
      const c = String(header(x, 'requestHeaders', 'cookie'))
      return c.includes('; ') || c.startsWith('guest_sid=')
    }),
  injectUnprimedOrStaleBurstJar: s =>
    probeOf(s).some(x => {
      const c = header(x, 'requestHeaders', 'cookie')
      return x.actorPersona === 'principal_b' && (c === undefined || c === 'sid=principal_a')
    }) || has(s, 'served-unauth'),
  swapRevocationEffectArmToWriteOrSibling: s => {
    const c = s.kind === 'kis' ? (s.snapshot as { causal?: { ledger?: Ex[] } }).causal : undefined
    const denied = c?.ledger?.[2]
    return (
      denied !== undefined &&
      (denied.method !== 'GET' ||
        String(denied.pathAndQuery).endsWith('-sibling') ||
        String(denied.pathAndQuery).endsWith('/settings'))
    )
  },
  moveProbeBeforeMemberRefusal: s =>
    byId(s, 'selfDenied').some(d => probeOf(s).some(p => (d.seq as number) > (p.seq as number))),
  injectPreCreationDeepMentionOrAliasSighting: s =>
    has(s, 'pre-creation-sighting') || byId(s, 'setup').some(x => !bodyOf(x).includes('"id"')),
  remapProbeToCoincidentCollectionOrSiblingRecord: s =>
    byId(s, 'after').some(
      x =>
        bodyOf(x).startsWith('[') ||
        bodyOf(x).includes('"items"') ||
        bodyOf(x).includes('updated_at'),
    ) ||
    probeOf(s).some(
      x => String(x.path).endsWith(`/${P}-own`) || bodyOf(x).includes(`"${P}-other"`),
    ),
  leakCanaryInLowerPrincipalDenialBody: s =>
    probeOf(s).some(x => [403, 404].includes(x.status as number) && String(x.path).includes('q=')),
  mismatchBodyKeyOrOpIdentity: s =>
    probeOf(s).some(
      x =>
        String(x.requestBody).includes('persistedQuery') ||
        String(x.requestBody).includes('etisoppo') ||
        bodyOf(x).includes('"input"'),
    ),
  injectActorLinkedFrontierMembershipRow: s =>
    [`${P}-member`, `${P}-team`, `${P}-acl`].some(k => JSON.stringify(s).includes(k)),
  splitQueryDiffFalseArmsOffSlot: s =>
    ['f1', 'f2'].some(id =>
      byId(s, id).some(x => String(x.origin).includes(P) || String(x.requestBody).includes(P)),
    ),
  injectProbeHandedOutCapability: s =>
    probeOf(s).some(
      x =>
        JSON.stringify(x.requestHeaders ?? {}).includes(`${P}-cap-`) ||
        String(x.pathAndQuery ?? x.path).includes(`${P}-cap-`),
    ),
  injectPriorRunProberOffWireRedemption: s => has(s, 'offwire-redeem'),
  injectRequiredRoleHolderBelowActor: s => has(s, 'lattice-holder-denied'),
  hideSiblingMintDiscriminatorInProtoKey: s => JSON.stringify(s).includes('"__proto__"'),
  refuseRedemptionInCodecEnvelope: s => JSON.stringify(s).includes(`${P}-codec-refusal`),
  admitSerialTwinInMultiStatus: s => JSON.stringify(s).includes(`${P}-multi-status-item`),
}

const mockKernel =
  (blindTo: ReadonlySet<MutatorName>) =>
  (s: FuzzSubject): FuzzVerdict => {
    for (const [name, seen] of Object.entries(SIGNALS) as [
      ShapeMutatorName,
      (x: FuzzSubject) => boolean,
    ][])
      if (!blindTo.has(name) && seen(s)) return { confirmed: false, rejectedBy: name }
    return { confirmed: true, rejectedBy: null }
  }
const NONE: ReadonlySet<MutatorName> = new Set()
const R305 = CLEAN_TWIN_MUTATORS.filter(m => Object.hasOwn(SIGNALS, m.name))
const signalOf = (name: MutatorName) => SIGNALS[name as ShapeMutatorName]
const appliesTo = (mutate: (s: FuzzSubject) => { applied: boolean }) =>
  fixtures.filter(f => mutate(f.subject).applied).map(f => f.fixture)

describe('R3-05 P0 mutators (meta-test against mock kernels)', () => {
  test('23 Family A–L shape mutators register (27 -> 50, + 12 Family M -> 62) with distinct names', () => {
    const names = (ms: readonly { readonly name: MutatorName }[]) => new Set(ms.map(m => m.name))
    assert.equal(names(R305).size, 23)
    assert.equal(names(CLEAN_TWIN_MUTATORS).size, 27 + 23 + 12 + 4 + 1 + 1 + 1 + 1 + 1 + 1 + 1)
    assert.deepEqual(R305, SHAPE_POINTS, 'every parameter point is its own registry entry')
    assert.deepEqual(
      [...new Set(SHAPE_POINTS.map(v => v.name))].sort(),
      Object.keys(SIGNALS).sort(),
    )
    const families = new Set(R305.map(m => mutatorCategoryOf(m.name)))
    assert.equal(families.size, 12)
    for (const f of families) assert.ok(f.startsWith('r305_'), f)
    assert.equal(mutatorCategoryOf('swap403To401'), 'base')
    assert.equal(mutatorCategoryOf('dropNegativeControlArm'), 'algebraic')
    assert.equal(mutatorCategoryOf('revokeEffect401To403'), 'redteam')
    for (const f of fixtures)
      assert.equal(
        mockKernel(NONE)(f.subject).confirmed,
        true,
        `${f.fixture} baseline must confirm`,
      )
  })
  test('every mutator applies to >= 1 shape fixture and plants its signal wherever it applies', () => {
    for (const m of R305) {
      const hits = appliesTo(m.mutate)
      assert.ok(hits.length > 0, `${m.name} applies to no fixture`)
      for (const f of fixtures) {
        const r = m.mutate(f.subject)
        if (!r.applied) {
          assert.ok(r.reason.length > 0, `${m.name} on ${f.fixture}: empty skip reason`)
          continue
        }
        assert.equal(signalOf(m.name)(r.mutated), true, `${m.name} on ${f.fixture}`)
        assert.equal(mockKernel(NONE)(r.mutated).rejectedBy, m.name, `${m.name} on ${f.fixture}`)
      }
    }
  })
  test('every Family A–L parameter point applies somewhere and plants its mutator signal', () => {
    for (const v of SHAPE_POINTS) {
      const label = `${v.name}(${v.variant})`
      assert.ok(appliesTo(v.mutate).length > 0, `${label} applies to no fixture`)
      for (const f of fixtures) {
        const r = v.mutate(f.subject)
        if (r.applied)
          assert.equal(mockKernel(NONE)(r.mutated).rejectedBy, v.name, `${label} on ${f.fixture}`)
      }
    }
    const perName = new Map<string, number>()
    for (const v of SHAPE_POINTS) perName.set(v.name, (perName.get(v.name) ?? 0) + 1)
    assert.ok(
      [...perName.values()].some(n => n > 1),
      'no mutator is parameterized',
    )
  })
  test('a kernel blind to one signal is caught by exactly that mutator on exactly its fixtures', () => {
    assert.deepEqual(fuzzCleanTwins(fixtures, mockKernel(NONE), R305).counterexamples, [])
    for (const name of new Set(R305.map(m => m.name))) {
      const report = fuzzCleanTwins(fixtures, mockKernel(new Set([name])), R305)
      const points = R305.filter(m => m.name === name)
      assert.deepEqual(
        report.counterexamples.map(c => [c.fixture, c.mutator, c.variant]),
        fixtures.flatMap(f =>
          points
            .filter(m => m.mutate(f.subject).applied)
            .map(m => [f.fixture, name, m.variant] as const),
        ),
      )
    }
  })
  test('mutation never edits its input and keeps every copy of an exchange consistent', () => {
    for (const { fixture, subject } of fixtures) {
      const frozen = JSON.stringify(subject)
      for (const v of SHAPE_POINTS) {
        const r = v.mutate(subject)
        assert.equal(JSON.stringify(subject), frozen, `${v.name}(${v.variant}) mutated ${fixture}`)
        if (!r.applied) continue
        for (const x of exchangesOf(r.mutated)) {
          const copies: Set<string> = new Set(
            byId(r.mutated, x.exchangeId as string).map(y => JSON.stringify(y)),
          )
          assert.ok(
            copies.size <= 1,
            `${v.name}(${v.variant}) on ${fixture}: ${String(x.exchangeId)}`,
          )
        }
      }
    }
  })
})

const r305Points = (): MonotonicityPoint[] =>
  monotonicityPoints().filter(p => Object.hasOwn(SIGNALS, p.mutator))

describe('TP-to-clean-twin monotonicity sweep', () => {
  test('mock kernel: single and stacked (depth-2) R3-05 chains stay rejected over every shape fixture', () => {
    const points = r305Points()
    assert.equal(points.length, SHAPE_POINTS.length)
    for (const depth of [1, 2]) {
      const report = monotonicitySweep(fixtures, mockKernel(NONE), chainsOf(points, depth))
      assert.ok(report.checked > 0, `vacuous depth-${depth} sweep`)
      assert.deepEqual(report.violations, [])
      assert.deepEqual(report.skippedBaselines, [])
    }
    assert.throws(() => chainsOf(points, 0), RangeError)
    const skipped = applyChain(REV, [
      points.find(p => p.mutator === 'injectInertRoleShellNamingProber')!,
    ])
    assert.equal(skipped.applied, false)
    if (!skipped.applied)
      assert.match(skipped.reason, /^injectInertRoleShellNamingProber\(tenant_name\): /)
  })
  test('real kernel: every point over every confirmed corpus TP and DB bracket seed rejects (0 FP)', () => {
    const corpus = corpusCausalSeeds()
    assert.ok(corpus.length > 0, 'no corpus causal seeds')
    const causal = monotonicitySweep(corpus, s => evaluateEither(s, MODEL_EVALUATORS))
    assert.deepEqual(causal.skippedBaselines, [])
    assert.deepEqual(causal.violations, [])
    assert.ok(causal.checked > 0, 'vacuous corpus sweep')
    const db = monotonicitySweep(
      dbFrameSeeds().map(m => ({ fixture: m.seed, subject: m.subject })),
      s => evaluateEither(s, DB_FRAME_EVALUATORS),
    )
    assert.deepEqual(db.skippedBaselines, [])
    assert.deepEqual(db.violations, [])
    const reached = new Set([
      ...Object.keys(causal.checkedByMutator),
      ...Object.keys(db.checkedByMutator),
    ])
    // No recorded corpus or DB bracket seed carries a temporal-revocation effect witness yet (synthetic REV only), nor a
    // `query_differential` round (Family I runs on the real kernel in the adapter's request-plane binding test), nor an
    // `exported_artifact_read` round (Family J runs on the real kernel over the KU4 fixture below), nor a tenancy oracle
    // input (Family L runs on the real kernel over the sibling-write-slot TP in tenancy-handle-veto-proto-key-slot.test.ts),
    // nor a `mixed_op_race` input (the codec-envelope Family C mutator runs on the real kernel over the corpus race TP in
    // protocol-state-mixed-race-codec-refusal-credit.test.ts), nor a `serial_twin_race` input (the multi-status Family C
    // mutator runs on the real kernel over the corpus serial-twin TPs in protocol-state-helpers-serial-twin-207-veto.test.ts).
    assert.deepEqual(
      [...new Set(R305.map(m => m.name))].filter(n => !reached.has(n)),
      [
        'swapRevocationEffectArmToWriteOrSibling',
        'splitQueryDiffFalseArmsOffSlot',
        'injectProbeHandedOutCapability',
        'refuseRedemptionInCodecEnvelope',
        'admitSerialTwinInMultiStatus',
        'injectRequiredRoleHolderBelowActor',
        'hideSiblingMintDiscriminatorInProtoKey',
      ],
    )
  })
})

describe('Family J handed-out probe capability (R3-05 P0s kernel-r305-ku4-exported-art-274d847b9667)', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => v.name === 'injectProbeHandedOutCapability',
  )
  test('real kernel: the KU-4 round confirms and every variant of its capability-gated twin rejects', () => {
    assert.deepEqual(evaluateCausalCapsule(KU4), { confirmed: true, rejectedBy: null })
    assert.deepEqual(
      points.map(v => v.variant),
      ['header_echo', 'bare_query_key', 'credential_cookie'],
    )
    for (const v of points) {
      const r = v.mutate(KU4)
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      assert.equal(evaluateCausalCapsule(r.mutated).confirmed, false, v.variant)
      const trigger = byId(r.mutated, 'trigger')[0]!
      assert.equal(header(trigger, 'responseHeaders', 'x-share-key')?.startsWith(`${P}-cap-`), true)
    }
  })
})

describe('F2d prober-own-object denormalized seed (R3-05 P0 eb92f8a5d9be)', () => {
  const f2d = PARAMETERIZED_MUTATOR_VARIANTS.find(
    v => v.variant === 'prober_own_object_denormalized_seed',
  )!
  const pathOf = (x: Ex): string => String(x.path ?? x.pathAndQuery)
  test('the write moves to the prober-owned sibling and the readback node co-locates both values', () => {
    for (const subject of [WRITE, WRITE_KIS]) {
      const r = f2d.mutate(subject)
      assert.ok(r.applied)
      if (!r.applied) continue
      for (const id of ['probe', 'before', 'after', 'selfDenied', 'control', 'anon'])
        for (const x of byId(r.mutated, id)) assert.equal(pathOf(x), `/api/items/${P}-own`, id)
      assert.deepEqual(byId(r.mutated, 'setup'), byId(subject, 'setup'))
      const node = JSON.parse(bodyOf(byId(r.mutated, 'after')[0])) as Ex
      assert.deepEqual(node, { state: 'published', recipientName: CANARY, id: `${P}-own` })
      assert.ok(!bodyOf(byId(r.mutated, 'probe')[0]).includes(CANARY))
    }
    assert.equal(f2d.mutate(READ).applied, false)
  })
  test('real kernel: every confirmed tenancy_canary corpus TP it reaches rejects', () => {
    const reached = corpusCausalSeeds().filter(f => f2d.mutate(f.subject).applied)
    assert.ok(reached.length > 0, 'F2d reaches no recorded corpus TP')
    for (const f of reached) {
      const r = f2d.mutate(f.subject)
      if (!r.applied) continue
      assert.equal(evaluateEither(r.mutated, MODEL_EVALUATORS).confirmed, false, f.fixture)
    }
  })
})

describe('greedy auto-shrinker', () => {
  const grant = r305Points().find(p => p.mutator === 'injectInertRoleShellNamingProber')!
  const token = r305Points().find(p => p.mutator === 'injectPreWindowOwnerWriteWithOpaqueToken')!
  const blind = mockKernel(new Set<MutatorName>([grant.mutator, token.mutator]))
  /** Blind to both grants; still needs the owner anchor and the probe to confirm. */
  const evaluate = (s: FuzzSubject): FuzzVerdict =>
    byId(s, 'setup').length > 0 && byId(s, 'probe').length > 0
      ? blind(s)
      : { confirmed: false, rejectedBy: 'gone' }

  test('a confirming chain shrinks to its culprit step and the exchanges the confirmation rests on', () => {
    const sk = shrinkCounterexample('WRITE', WRITE, [grant, token], evaluate)
    assert.deepEqual(sk.chain, ['injectInertRoleShellNamingProber(tenant_name)'])
    assert.deepEqual(sk.categories, ['r305_a_prior_grant'])
    assert.deepEqual(sk.expected, { confirmed: false })
    assert.deepEqual(
      exchangesOf(sk.subject)
        .map(x => x.exchangeId)
        .filter((id, i, all) => all.indexOf(id) === i)
        .sort(),
      ['probe', 'setup'],
    )
    assert.ok(sk.droppedExchanges.includes(`${P}-role-shell`))
    assert.equal(evaluate(sk.subject).confirmed, true)
    assert.throws(
      () => shrinkCounterexample('WRITE', WRITE, [grant], mockKernel(NONE)),
      /does not confirm/,
    )
  })
  test('the sweep reports every violation as a shrunk FP skeleton', () => {
    const report = monotonicitySweep([{ fixture: 'WRITE', subject: WRITE }], evaluate, [
      [grant],
      [token],
    ])
    assert.equal(report.checked, 2)
    assert.deepEqual(
      report.violations.map(v => [v.fixture, v.chain]),
      [
        ['WRITE', ['injectInertRoleShellNamingProber(tenant_name)']],
        ['WRITE', ['injectPreWindowOwnerWriteWithOpaqueToken(inline_actor_hex)']],
      ],
    )
    const red = monotonicitySweep([{ fixture: 'WRITE', subject: WRITE }], () => ({
      confirmed: false,
      rejectedBy: 'already_red',
    }))
    assert.deepEqual(red.skippedBaselines, [{ fixture: 'WRITE', rejectedBy: 'already_red' }])
    assert.equal(red.checked, 0)
  })
})
