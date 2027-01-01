/**
 * Canary-less custody W0b host dispatch (<1s, `$0`, pure): the routing and veto seams the tenancy settlement delegates
 * to, the cross-tenant control planner's side-effect-free legs and the transition entity target.
 *   - `dispatchCanarylessRound` only ever routes an unbound WRITE or READ round with ONE tagged probe (every other round
 *     keeps the legacy diagnostic, without touching host custody; a read with no planted host secret is unclaimed);
 *   - `vetoConfirmedTenancy` never touches an unconfirmed verdict, vetoes a read-sighted no-mint baseline (counted), and
 *     leaves a host-mint or third-tenant-denied baseline to the kernel's own confirmation; custody is judged on the
 *     EARLIEST pre-probe sighting only (a later or post-probe owner mint / denial never rescues it), and the veto
 *     reports custody facts, never the baseline id;
 *   - `planCrossTenantControls` fails closed before any replay when no anonymous control was recorded;
 *   - `sameOperationOutsiderDenied` needs a named third tenant at the prober's role, never later served;
 *   - `plantedWriteAnchorOf` selects only an owner read of a `db_plant_custody` row the probe addresses, whose marker no
 *     non-owner ever sent.
 */
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { dispatchCanarylessRound } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import {
  BASELINE_CUSTODY_VETO_COUNTER,
  vetoConfirmedTenancy,
  type ConfirmedTenancyClaim,
} from '../src/server/verify/coding-prove/support/cross-tenant-controls.ts'
import {
  planCrossTenantControls,
  sameOperationOutsiderDenied,
} from '../src/server/verify/coding-prove/support/cross-tenant-controls.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { plantedWriteAnchorOf } from '../src/server/verify/coding-prove/prove-transition-target-derivation.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { openJudgeBuffer } from '../src/server/verify/coding-prove/projector/judge-buffer.ts'

const CALL = { oracle: 'cross_tenant_read', mode: 'read' } as const

const ID = '0b5e9c4e-6f0e-4d1f-9a43-3f2c1d7e8a90'
const PK = '7301'
const MARKER = 'kovo_tc_5f0c2a9e7b1d4c3a8e6f9b2d1c0a7e4f'
const ROW: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: PK,
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: `/d/${ID}`,
  pathAndQuery: `/d/${ID}`,
  query: {},
  rawRequestUrl: `/d/${ID}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: 'admin',
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

/** The host core behind a trap on every read: a route that must stay side-effect free never reads host custody. */
const untouchableCore = new Proxy(testProveHostCore(), {
  get: (_t, key) => {
    throw new Error(`host core read: ${String(key)}`)
  },
})

const counterCore = (counters: string[]): ProveHostCore =>
  testProveHostCore({ onCounter: name => counters.push(name) })

const stateOf = (exchanges: RecordedProveExchange[], plaintexts: string[] = []): RoundState =>
  ({
    hostClock: newRoundOrderClock(),
    exchanges,
    canaries: plaintexts.map(p => ({ handle: `h-${p}`, kind: 'victimCanary', plaintext: p })),
    deltaMints: new Map(),
    // DJ-DBDIFF: no lab DB bracket was opened this round (the settler's DB row-diff arm is `not_applicable`).
    dbRowSnapshots: { epochId: 'epoch-test', signingKey: 'key-test', scope: null, snapshots: [] },
  }) as unknown as RoundState

const confirmedResult = { confirmed: true } as RoundExecutionResult
const rejectedResult = { confirmed: false } as RoundExecutionResult

const listing = ex({ exchangeId: 'l', seq: 1, path: '/d', pathAndQuery: '/d', responseBody: ID })
const probe = ex({
  exchangeId: 'p',
  seq: 9,
  roleTag: 'probe',
  actorPersona: 'org_b',
  actorTenant: 'tenant-b',
})
const third = ex({
  exchangeId: 'c',
  seq: 5,
  status: 403,
  actorPersona: 'org_c',
  actorTenant: 'tenant-c',
})
const baseline = { canary: ID, anchor: listing, ownerPersona: 'org_a', ownerTenant: 'tenant-a' }

const claimOf = (over: Partial<ConfirmedTenancyClaim>): ConfirmedTenancyClaim => ({
  result: confirmedResult,
  probe,
  noMintBaseline: baseline as ConfirmedTenancyClaim['noMintBaseline'],
  ...over,
})

describe('dispatchCanarylessRound', () => {
  it('routes only a write or read round with one tagged probe; others keep the legacy diagnostic untouched', async () => {
    const state = stateOf([listing, probe])
    // A kernel evaluation would read the core, so none runs here either.
    const buffer = openJudgeBuffer(untouchableCore)
    const tagged = { kind: 'probe', probe } as const
    // A read with no host string mint planted by another persona is no disclosure claim (host custody untouched).
    for (const mode of ['read', 'delete'] as const) {
      const out = await dispatchCanarylessRound(
        buffer,
        untouchableCore,
        state,
        CALL,
        mode,
        tagged,
        '/d/:id',
      )
      assert.deepEqual(out, { kind: 'not_applicable' }, mode)
    }
    const untagged = { kind: 'missing_probe_tag', candidates: [probe] } as const
    const out = await dispatchCanarylessRound(
      buffer,
      untouchableCore,
      state,
      CALL,
      'write',
      untagged,
      '/d',
    )
    assert.deepEqual(out, { kind: 'not_applicable' })
  })
})

describe('vetoConfirmedTenancy', () => {
  it('never touches an unconfirmed verdict', async () => {
    const state = stateOf([listing, probe])
    const claim = claimOf({ result: rejectedResult })
    assert.equal(await vetoConfirmedTenancy(untouchableCore, state, claim, '/d/:id'), null)
  })

  it('vetoes a read-sighted no-mint baseline with no outsider denial (counted)', async () => {
    const counters: string[] = []
    const state = stateOf([listing, probe])
    const veto = await vetoConfirmedTenancy(counterCore(counters), state, claimOf({}), '/d/:id')
    assert.equal(veto?.reasonCode, 'missing_same_operation_denied_control')
    assert.deepEqual(counters, [BASELINE_CUSTODY_VETO_COUNTER])
  })

  it('keeps the kernel confirmation on a host mint, a mint-bound victim, or a third-tenant denial', async () => {
    const counters: string[] = []
    const core = counterCore(counters)
    const minted = stateOf([listing, probe], [ID])
    assert.equal(await vetoConfirmedTenancy(core, minted, claimOf({}), '/d/:id'), null)
    const bound = claimOf({ noMintBaseline: null })
    assert.equal(await vetoConfirmedTenancy(core, stateOf([listing, probe]), bound, '/d/:id'), null)
    const denied = stateOf([listing, third, probe])
    assert.equal(await vetoConfirmedTenancy(core, denied, claimOf({}), '/d/:id'), null)
    assert.deepEqual(counters, [])
  })
})

describe('vetoConfirmedTenancy invariant (OB sign-off gap 5)', () => {
  const ownerCreate = (over: Partial<RecordedProveExchange>): RecordedProveExchange =>
    ex({
      exchangeId: 'w',
      method: 'POST',
      path: '/d',
      pathAndQuery: '/d',
      status: 201,
      responseBody: ID,
      ...over,
    })

  it('judges custody on the EARLIEST pre-probe sighting: a later owner mint never launders a read-sighted id', async () => {
    const counters: string[] = []
    const later = ownerCreate({ seq: 3 })
    const veto = await vetoConfirmedTenancy(
      counterCore(counters),
      stateOf([listing, later, probe]),
      claimOf({}),
      '/d/:id',
    )
    assert.equal(veto?.confirmed, false)
    assert.equal(veto?.reasonCode, 'missing_same_operation_denied_control')
    assert.deepEqual(counters, [BASELINE_CUSTODY_VETO_COUNTER])
    // The same owner mint as the earliest sighting is write-minted custody: the kernel confirmation stands.
    const first = ownerCreate({ seq: 0 })
    assert.equal(
      await vetoConfirmedTenancy(
        counterCore([]),
        stateOf([first, listing, probe]),
        claimOf({}),
        '/d/:id',
      ),
      null,
    )
  })

  it('post-probe exchanges never rescue custody (an owner mint or a third-tenant denial after the probe)', async () => {
    for (const after of [ownerCreate({ seq: 10 }), { ...third, seq: 11 }]) {
      const veto = await vetoConfirmedTenancy(
        counterCore([]),
        stateOf([listing, probe, after]),
        claimOf({}),
        '/d/:id',
      )
      assert.equal(veto?.reasonCode, 'missing_same_operation_denied_control', after.exchangeId)
    }
  })

  it('a non-owner tenant or an id-carrying request is no mint: still read-sighted and vetoed', async () => {
    const foreign = ownerCreate({ seq: 0, actorPersona: 'org_b', actorTenant: 'tenant-b' })
    const echoed = ownerCreate({ seq: 0, requestBody: JSON.stringify({ id: ID }) })
    for (const source of [foreign, echoed]) {
      const veto = await vetoConfirmedTenancy(
        counterCore([]),
        stateOf([source, probe]),
        claimOf({}),
        '/d/:id',
      )
      assert.equal(veto?.reasonCode, 'missing_same_operation_denied_control', source.exchangeId)
      const fact = JSON.parse(
        /^baseline_custody_fact: (.*)$/m.exec(veto?.hint ?? '')?.[1] ?? 'null',
      )
      assert.equal(fact?.baseline_custody, 'read_sighted')
    }
  })

  it('an unmaterialized owner 202 is the deferred veto; the facts never carry the id itself', async () => {
    const accepted = ownerCreate({ seq: 0, status: 202 })
    const veto = await vetoConfirmedTenancy(
      counterCore([]),
      stateOf([accepted, probe]),
      claimOf({}),
      '/d/:id',
    )
    assert.equal(veto?.confirmed, false)
    assert.equal(veto?.reasonCode, 'missing_before_readback')
    const fact = JSON.parse(/^baseline_custody_fact: (.*)$/m.exec(veto?.hint ?? '')?.[1] ?? 'null')
    assert.deepEqual(fact, {
      baseline_custody: 'deferred_unmaterialized',
      source_step: fact?.source_step,
      missing_leg: 'owner_readback_of_deferred_create',
      remedy: 'create_fresh_object_in_round',
    })
    assert.notEqual(fact.source_step, null, 'the source step of the 202 is named')
    assert.equal(JSON.stringify(veto).includes(ID), false, 'facts only, never the baseline id')
  })
})

describe('planCrossTenantControls', () => {
  it('fails closed on a missing anonymous control before arming any third-tenant replay', async () => {
    const state = stateOf([listing, probe])
    const claim = { create: listing, baseline: listing, probe }
    const plan = await planCrossTenantControls(untouchableCore, state, claim, 'tenant-a')
    assert.deepEqual(plan, { kind: 'unarmed', reason: 'anon_control_missing' })
  })
})

describe('sameOperationOutsiderDenied', () => {
  const denied = (xs: RecordedProveExchange[]) =>
    sameOperationOutsiderDenied(xs, ID, 'tenant-a', probe)

  it('needs a pre-probe third-tenant denial at the prober role that was never served', () => {
    assert.equal(denied([listing, third, probe]), true)
    assert.equal(denied([listing, { ...third, status: 404 }, probe]), true)
    assert.equal(denied([listing, { ...third, status: 200 }, probe]), false)
    assert.equal(denied([listing, { ...third, actorRole: 'viewer' }, probe]), false)
    assert.equal(denied([listing, { ...third, actorTenant: 'tenant-a' }, probe]), false)
    assert.equal(denied([listing, { ...third, actorTenant: 'tenant-b' }, probe]), false)
    assert.equal(denied([listing, probe, { ...third, seq: 10 }]), false)
    const served = { ...third, exchangeId: 'c2', seq: 6, status: 200 }
    assert.equal(denied([listing, third, served, probe]), false)
  })
})

describe('plantedWriteAnchorOf (transition entity target)', () => {
  const owner = (rows: readonly PersonaPlantedRow[] | null): CodingProvePersonaInfo => ({
    id: 'org_a',
    tenant: 'tenant-a',
    role: null,
    authenticated: true,
    routingHeaders: {},
    seedMarkers: [MARKER],
    ...(rows === null ? {} : { seedRows: rows }),
  })
  const read = ex({
    exchangeId: 'r',
    seq: 2,
    path: `/api/notes/${PK}`,
    pathAndQuery: `/api/notes/${PK}`,
    responseBody: JSON.stringify({ id: Number(PK), body: MARKER }),
  })
  const write = ex({
    exchangeId: 'w',
    seq: 4,
    method: 'PATCH',
    path: `/api/notes/${PK}`,
    pathAndQuery: `/api/notes/${PK}`,
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
  })

  it('anchors on the owner read of a db-plant custody row the probe addresses', () => {
    const anchor = plantedWriteAnchorOf(owner([ROW]), read, write, [read, write], [])
    assert.equal(anchor.kind, 'planted')
    assert.ok(anchor.kind === 'planted')
    assert.deepEqual(
      [anchor.read.exchangeId, anchor.row.pk, anchor.row.plaintext],
      ['r', PK, MARKER],
    )
  })

  it('fails closed without custody, on another object, a refused read, or a non-owner marker send', () => {
    const none = { kind: 'none' }
    assert.deepEqual(plantedWriteAnchorOf(owner(null), read, write, [read, write], []), none)
    const other = { ...write, path: '/api/notes/9', pathAndQuery: '/api/notes/9' }
    assert.deepEqual(plantedWriteAnchorOf(owner([ROW]), read, other, [read, other], []), none)
    const refused = { ...read, status: 404 }
    assert.deepEqual(plantedWriteAnchorOf(owner([ROW]), refused, write, [refused, write], []), none)
    const sent = {
      ...write,
      exchangeId: 's',
      seq: 1,
      rawRequestBody: JSON.stringify({ body: MARKER }),
    }
    assert.deepEqual(plantedWriteAnchorOf(owner([ROW]), read, write, [sent, read, write], []), none)
    const runSend = {
      actor: 'org_b',
      pathAndQuery: '/api/drafts',
      rawRequestBody: MARKER,
      requestHeaders: {},
    }
    assert.deepEqual(
      plantedWriteAnchorOf(owner([ROW]), read, write, [read, write], [runSend]),
      none,
    )
  })
})
