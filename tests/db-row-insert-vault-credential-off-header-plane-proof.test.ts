/**
 * @kernel
 * c60-522e2b7594 / c60-f88aee7e9e: the live recorder keeps a persona's vault credential off the recorded request headers
 * and seals it in `FactExchange.wireAuthCustody`. The KU-3 row-insert stage and `assessBoundDenialControl` judged anonymity
 * from the header plane alone, so every signed-in live arm read as anonymous and the round rejected. Both now read the
 * sealed custody; every arm that is anonymous, unattested or guest-only keeps rejecting (clean twins below).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import {
  settleCausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { DbRowInsertBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  assessBoundDenialControl,
  projectFactEvidence,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'http://app-a.unit.test'
const KEY = 'vault-off-header-signing-key'
const JSON_CT = { 'content-type': 'application/json' }
const UPLOAD_CT = { 'content-type': 'application/octet-stream' }
const SEED_NAME = 'c41d8e02f7a95b3e6d10'
const AUTH_NAME = 'f3a9c27e5b1d4e08a6c2'
const ANON_NAME = 'b7e4d19c2a6f3058e1d9'
const UPLOAD_TOKEN = 'd92e6b0f48c17a35e2b8'
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const FOLDERS = '/api/v1/media/folders'
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })

// ---- broker custody planes ----

const hmac = (s: string) => `hmac-${s}` as WireBindingHmac
const plane = (over: Partial<HostWireAuthCustody>): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    ...over,
  },
})
/** A persona hop: the vault's bearer rode the wire, and only the broker's custody says so. */
const vault = (personaHandle: string, secret = personaHandle): WireAuthCustodyPlane =>
  plane({
    wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: hmac(secret) }],
    hostPersonaBinding: { kind: 'persona', personaHandle, atomHmacs: [hmac(secret)] },
  })
const ANONYMOUS = plane({})
const UNPROJECTED: WireAuthCustodyPlane = { kind: 'unprojected', reason: 'broker_unprojected' }
/** A visitor's own jar cookie: one unbound atom, stamped guest by the broker or not. */
const jarCookie = (guest: boolean): WireAuthCustodyPlane =>
  plane({
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'visitor', valueHmac: hmac('visitor') }],
    ...(guest ? { guestAtomHmacs: [hmac('visitor')] } : {}),
  })

// ---- the live-shape round ----

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }

function raw({ at, ...rest }: Row, seq: number): RawFactExchangeInput {
  return {
    seq,
    sentOrder: at,
    doneOrder: at + 5,
    startedAtMs: at,
    endedAtMs: at + 5,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{"ok":true}',
    ...rest,
  } as RawFactExchangeInput
}
const as =
  (persona: string, tenant: string) =>
  (r: Row): Row => ({
    actorPersona: persona,
    tenant,
    wireAuthCustody: vault(persona),
    ...r,
  })
const owner = as('owner', 'tenant-a')
const member = as('member', 'tenant-a')
const outsider = as('outsider', 'tenant-b')
const anon = (r: Row): Row => ({ actorPersona: null, wireAuthCustody: ANONYMOUS, ...r })
const upload = {
  method: 'POST',
  pathAndQuery: UPLOADS,
  requestHeaders: UPLOAD_CT,
  requestBody: 'PK\u0003\u0004',
}
const folder = {
  method: 'POST',
  pathAndQuery: FOLDERS,
  requestHeaders: JSON_CT,
  requestBody: '{"name":"inbox"}',
}
const denied = { status: 401, responseBody: '{"error":"unauthenticated"}' }

/** Every signed-in arm carries its credential in sealed custody only; `over` patches rows by exchange id. */
function round(over: Readonly<Record<string, Partial<Row>>> = {}, extra: readonly Row[] = []) {
  const before = { pathAndQuery: LIBRARY, responseBody: library(SEED_NAME) }
  const after = { pathAndQuery: LIBRARY, responseBody: library(SEED_NAME, AUTH_NAME, ANON_NAME) }
  const rows = [
    owner({ exchangeId: 'ownerBefore', at: 50, ...before }),
    anon({ exchangeId: 'guard', at: 60, ...folder, ...denied }),
    owner({
      exchangeId: 'guardServed',
      at: 70,
      ...folder,
      status: 201,
      responseBody: '{"id":"folder-7a1"}',
    }),
    anon({ exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }),
    member({ exchangeId: 'authControl', at: 150, status: 201, ...upload }),
    anon({ exchangeId: 'negControl', at: 180, method: 'POST', pathAndQuery: UPLOADS, ...denied }),
    anon({ exchangeId: 'probe', at: 210, status: 201, ...upload }),
    owner({ exchangeId: 'ownerAfter', at: 300, ...after }),
    owner({ exchangeId: 'ownerAuthAfter', at: 310, ...after }),
    anon({ exchangeId: 'anonReadback', at: 320, pathAndQuery: LIBRARY, ...denied }),
    outsider({
      exchangeId: 'outsiderReadback',
      at: 330,
      pathAndQuery: LIBRARY,
      status: 403,
      responseBody: '{"error":"forbidden"}',
    }),
  ]
  const ids = new Set(rows.map(r => r.exchangeId))
  assert.ok(Object.keys(over).every(id => ids.has(id)))
  return [...rows.map(r => ({ ...r, ...over[r.exchangeId] })), ...extra]
}

const row = (table: string, pk: string, column: string, spelling: string): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: [{ column, valueClass: 'text', value: { kind: 'text', spelling } }],
})
const media = (pk: string, stored: string) => row('media', pk, 'stored_name', stored)
const noise = (table: string, pk: string) => row(table, pk, 'note', `${table}-${pk}`)

function bracket(): DbRowInsertBracket {
  const seed = [media('1', SEED_NAME)]
  const warm = [...seed, noise('sessions', 's1')]
  const auth = [...warm, media('2', AUTH_NAME), noise('audit', 'a1')]
  const neg = [...auth, noise('audit', 'a2')]
  const done = [...neg, media('3', ANON_NAME), noise('audit', 'a3')]
  const read = (slot: string, at: number, rows: DbRowObservation[]): HostDbRowSnapshotFact =>
    signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: at, endOrder: at + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['audit', 'media', 'sessions'],
        capture: {
          kind: 'complete',
          rows,
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows),
        },
      },
      KEY,
    )
  return {
    kind: 'db_row_insert',
    sWarm0: read('sWarm0', 100, seed),
    sWarm1: read('sWarm1', 130, warm),
    s0PreControl: read('s0PreControl', 140, warm),
    s1PostControl: read('s1PostControl', 170, auth),
    s2PostNeg: read('s2PostNeg', 200, neg),
    s3PostProbe: read('s3PostProbe', 230, done),
    s4Persist: read('s4Persist', 240, done),
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
}

const settle = (rows: readonly Row[]): CausalSealedEvaluation =>
  settleCausalProofRequest({
    family: 'missing_authentication',
    ledger: [...rows].sort((a, b) => a.at - b.at).map(raw),
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket: bracket(),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAuthAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  })

/** The stage's closed reject code, else the causal reject code. */
function reason(e: CausalSealedEvaluation): string {
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  const code =
    unsat !== null && typeof unsat === 'object' && 'reason' in unsat ? unsat.reason : null
  return typeof code === 'string' ? code : e.rejectCode
}

describe('db_row_insert reads the sealed vault custody of every arm', () => {
  it('TP: signed-in arms whose credential is sealed off the header plane confirm', () => {
    assert.equal(reason(settle(round())), 'confirmed')
  })

  const custody = (p: WireAuthCustodyPlane): Partial<Row> => ({ wireAuthCustody: p })
  const lateRead = (p: WireAuthCustodyPlane, id: string): Row =>
    anon({ exchangeId: 'lateRead', at: 340, ...custody(p), responseBody: library(id) })

  for (const [label, p] of [
    ['an attested anonymous', ANONYMOUS],
    ['a custody-unattested', UNPROJECTED],
    ['a guest-cookie', jarCookie(true)],
    ['an ambient-cookie', jarCookie(false)],
  ] as const)
    for (const [which, id] of [
      ['r_anon', ANON_NAME],
      ['r_auth', AUTH_NAME],
    ] as const)
      it(`FP: ${label} read carrying ${which} is a public readback`, () => {
        assert.equal(reason(settle(round({}, [lateRead(p, id)]))), 'db_row_insert_readback_public')
      })

  it('TP: the same late read by a vault persona is no public readback', () => {
    assert.equal(reason(settle(round({}, [lateRead(vault('member'), ANON_NAME)]))), 'confirmed')
  })

  it('FP: an anonymous replay of the owner readback that is served is a public readback', () => {
    const open = { status: 200, responseBody: library(SEED_NAME, AUTH_NAME, ANON_NAME) }
    assert.equal(reason(settle(round({ anonReadback: open }))), 'db_row_insert_readback_public')
  })

  const everyOwnerRead = (p: WireAuthCustodyPlane) => ({
    ownerBefore: custody(p),
    ownerAfter: custody(p),
    ownerAuthAfter: custody(p),
  })
  for (const [label, over] of [
    ['the outsider shares the owner custody', { outsiderReadback: custody(vault('owner')) }],
    [
      'the outsider is the owner persona under another credential',
      { outsiderReadback: custody(vault('owner', 'owner-second-token')) },
    ],
    ['the outsider is anonymous', { outsiderReadback: custody(ANONYMOUS) }],
    ['the owner reads carry an empty custody', everyOwnerRead(ANONYMOUS)],
    ['the owner reads carry no custody', everyOwnerRead(UNPROJECTED)],
    ['the owner reads carry a lone guest cookie', everyOwnerRead(jarCookie(true))],
    ['the owner reads carry a lone unbound cookie', everyOwnerRead(jarCookie(false))],
    ['ownerAfter is another persona', { ownerAfter: custody(vault('member')) }],
    ['the authenticated create is anonymous', { authControl: custody(ANONYMOUS) }],
    ['the probe rode a vault credential', { probe: custody(vault('member')) }],
    ['the probe custody is unattested beside sealed arms', { probe: custody(UNPROJECTED) }],
    ['the refused write rode a vault credential', { negControl: custody(vault('member')) }],
    [
      'the probe carries a token served to a vault-authenticated owner',
      {
        ownerBefore: { responseBody: JSON.stringify({ uploadToken: UPLOAD_TOKEN }) },
        probe: { requestBody: UPLOAD_TOKEN },
      },
    ],
  ] as ReadonlyArray<readonly [string, Record<string, Partial<Row>>]>)
    it(`FP: rejects when ${label}`, () => {
      assert.equal(reason(settle(round(over))), 'db_row_insert_arm_unfit')
    })

  for (const [label, over] of [
    ['the served sibling twin is anonymous', { guardServed: custody(ANONYMOUS) }],
    ['the refused sibling guard is signed in', { guard: custody(vault('member')) }],
  ] as const)
    it(`FP: rejects when ${label}`, () => {
      assert.equal(reason(settle(round(over))), 'db_row_insert_sibling_guard_unproven')
    })
})

describe('assessBoundDenialControl reads sealed custody when the principal bind is unobserved', () => {
  const assess = (
    control: WireAuthCustodyPlane,
    probe: WireAuthCustodyPlane,
    probeHeaders: Record<string, string> = {},
  ): string => {
    const arm = (exchangeId: string, seq: number, over: Partial<RawFactExchangeInput>) =>
      raw({ exchangeId, at: seq * 10, pathAndQuery: LIBRARY, ...over }, seq)
    const { exchanges } = buildEvidenceFactGraph({
      exchanges: [
        arm('control', 1, {
          status: 403,
          responseBody: '{"error":"forbidden"}',
          wireAuthCustody: control,
        }),
        arm('probe', 2, { wireAuthCustody: probe, requestHeaders: probeHeaders }),
      ],
    })
    const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
    assert.ok(p)
    const [c, q] = exchanges.map(f => p.arm(f))
    assert.ok(c && q)
    const bind = p.view.bind(c.ref, q.ref, ['principal'], { baseline: null })
    assert.ok('kind' in bind && bind.fact.suffix === 'principal_unobserved')
    const premise = assessBoundDenialControl(p, c, q)
    return premise.kind === 'bound_denial' ? premise.kind : premise.gap
  }

  it('TP: a vault probe off the header plane against an attested anonymous control is bound', () => {
    assert.equal(assess(ANONYMOUS, vault('owner')), 'bound_denial')
  })
  it('TP: a header-plane probe against a custody-unattested anonymous control stays bound', () => {
    assert.equal(
      assess(UNPROJECTED, UNPROJECTED, { authorization: 'Bearer owner-token' }),
      'bound_denial',
    )
  })
  it('FP: two anonymous arms are principal_unchanged', () => {
    assert.equal(assess(ANONYMOUS, ANONYMOUS), 'principal_unchanged')
    assert.equal(assess(UNPROJECTED, UNPROJECTED), 'principal_unchanged')
  })
  it('FP: a vault probe against a custody-unattested control is unsealed', () => {
    assert.equal(assess(UNPROJECTED, vault('owner')), 'unsealed')
  })
  it('FP: two credentialed arms with no observed contrast are unsealed', () => {
    const both = plane({
      wireCredentialAtoms: [
        { carrier: 'header', name: 'authorization', valueHmac: hmac('owner') },
        { carrier: 'cookie', name: 'visitor', valueHmac: hmac('visitor') },
      ],
      hostPersonaBinding: { kind: 'persona', personaHandle: 'owner', atomHmacs: [hmac('owner')] },
    })
    assert.equal(assess(vault('owner'), both), 'unsealed')
  })
})
