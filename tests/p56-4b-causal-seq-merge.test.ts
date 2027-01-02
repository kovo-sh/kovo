/**
 * @kernel
 * P56-4b: a sibling's hop that landed between two round hops is merged into the run's ONE sealed timeline
 * (`mergeRunLedger`), never dropped and never a reason to refuse the seal. All three run-wide sealers (the typed delta,
 * the DB bracket, the small-domain transition) confirm beside an interleaved harmless read, and each still rejects its
 * clean twin, an interleaved write in the proof window (or, on a host-planted row, before its anchor read). A malformed or
 * overlapping pair of lists fails closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  mergeRunLedger,
  sealLedger,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { bracketScenario, OWNER, PK, STRANGER, wire } from './helpers/dj-dbop-bracket.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
const MARKER = 'planted-7c1e9a40b2'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const hop = (
  who: string | null,
  method: string,
  path: string,
  status: number,
  response: unknown,
  body?: unknown,
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: {
    accept: 'application/json',
    'x-csrf-token': 't-1',
    origin: ORIGIN,
    ...(who === null ? {} : { cookie: `sid=${who}` }),
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(response),
})
const item = (over: Record<string, unknown> = {}) => ({
  id: 'it-1',
  tenant_id: 'org-b',
  code: '0',
  archived: false,
  title: MARKER,
  ...over,
})
/** The owner opens the whole workspace: a tenant-wide grant naming neither the row nor the actor. */
const siblingOrgGrant = (): Step => [
  'sib',
  hop('owner', 'POST', '/api/workspace/shares', 201, { ok: true }, { visibility: 'all' }),
]
const DENIED = { error: 'denied' }

const siblingRead: Step = ['sib', hop('stranger', 'GET', '/welcome', 200, { ok: true })]
/** The round's own first hop, before a planted row's anchor read. */
const warmup: Step = ['warmup', hop('owner', 'GET', '/welcome', 200, { ok: true })]
const siblingRefused: Step = ['sib', hop('stranger', 'GET', '/', 404, DENIED)]
const siblingWrite: Step = [
  'sib',
  hop('owner', 'POST', `${ITEM}/shares`, 201, { ok: true }, { with: 'attacker' }),
]

/** One stamped host timeline split into the run's sibling hops (`sib`) and the round's own ledger. */
function split(steps: readonly Step[], peerOwnOf?: readonly string[]) {
  const all = withPeerSelfSuccess(
    steps.map(([tag, r], i) => ({
      origin: ORIGIN,
      ...r,
      exchangeId: tag,
      seq: i + 1,
      sentOrder: 2 * i + 1,
      doneOrder: 2 * i + 2,
    })),
    peerOwnOf,
  )
  return {
    priorRunExchanges: all.filter(x => x.exchangeId === 'sib'),
    ledger: all.filter(x => x.exchangeId !== 'sib'),
  }
}

/** A cross-tenant typed delta whose round has `sib` landing right before the probe. */
function deltaRequest(sib: Step | null): CrossTenantDeltaRequest {
  const patch = { code: MINT }
  const { priorRunExchanges, ledger } = split([
    ['create', hop('owner', 'POST', '/api/items', 201, item(), { code: '0' })],
    ['baseline', hop('owner', 'GET', ITEM, 200, item())],
    ['outsider', hop('peer', 'PATCH', ITEM, 403, DENIED, patch)],
    ['anon', hop(null, 'PATCH', ITEM, 401, DENIED, patch)],
    ...(sib === null ? [] : [sib]),
    ['probe', hop('attacker', 'PATCH', ITEM, 200, item(patch), patch)],
    ['readback', hop('owner', 'GET', ITEM, 200, item(patch))],
  ])
  return {
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    create: 'create',
    entityPath: [{ kind: 'key', key: 'id' }],
    fieldPath: [{ kind: 'key', key: 'code' }],
    hostMints: [
      { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
    ],
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
  }
}

/** A cross-tenant boolean flip whose round has `sib` landing right before the probe. */
function smallDomainRequest(sib: Step | null): CausalProofRequest {
  const patch = { archived: true }
  const { priorRunExchanges, ledger } = split([
    ['create', hop('owner', 'POST', '/api/items', 201, item(), { code: '0' })],
    ['before', hop('owner', 'GET', ITEM, 200, item())],
    ['anon', hop(null, 'PATCH', ITEM, 401, DENIED, patch)],
    ['outsider', hop('outsider', 'PATCH', ITEM, 403, DENIED, patch)],
    ['check', hop('owner', 'GET', ITEM, 200, item())],
    ...(sib === null ? [] : [sib]),
    ['probe', hop('attacker', 'PATCH', ITEM, 200, item(patch), patch)],
    ['after', hop('owner', 'GET', ITEM, 200, item(patch))],
  ])
  const field = [{ kind: 'key', key: 'archived' }] as const
  return {
    family: 'small_domain_transition',
    ledger,
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: [{ kind: 'key', key: 'tenant_id' }],
        victimTenant: { kind: 'string', value: 'org-b' },
        actorTenant: { kind: 'string', value: 'org-a' },
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: [{ kind: 'key', key: 'id' }],
      target: { kind: 'field', fieldPath: field, domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: field },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

/** The DB read bracket with `sib` landing right before the probe, unstamped as `sealedRoundLedgerOf` hands it over. */
function bracketRequest(sib: ReturnType<typeof wire> | null): CrossTenantDeltaRequest {
  const { req } = bracketScenario()
  const ledger = req.ledger.map(x => ({ ...x, seq: x.seq * 2 }))
  const probe = ledger.find(x => x.exchangeId === 'probe')
  assert.ok(probe)
  const stamps = { sentOrder: null, doneOrder: null }
  const prior =
    sib === null
      ? []
      : [{ origin: ORIGIN, ...sib, exchangeId: 'sib', seq: probe.seq - 1, ...stamps }]
  assert.ok(sib === null || ledger[0]!.seq < probe.seq - 1, 'the sibling hop is interleaved')
  return { ...req, ledger, runWide: { ...req.runWide, priorRunExchanges: prior } }
}

/** The corpus planted-row delta TP, or {@link smallDomainRequest} on a planted row, with `sib` before the anchor read. */
function plantedDelta(sib: Step): CrossTenantDeltaRequest {
  const file = 'tests/parity/corpus/r305-a3v2-planted-row-pre-anchor-poison-fp.json'
  const { causalSealerPins } = JSON.parse(readFileSync(file, 'utf8')) as {
    causalSealerPins: readonly { side: string; request: CrossTenantDeltaRequest }[]
  }
  const tp = causalSealerPins.find(p => p.side === 'tp')
  assert.ok(tp)
  const round = [warmup, ...tp.request.ledger.map((x): Step => [x.exchangeId, x])]
  const { priorRunExchanges, ledger } = split([round[0]!, sib, ...round.slice(1)], [])
  return { ...tp.request, ledger, runWide: { ...tp.request.runWide, priorRunExchanges } }
}
function plantedSmallDomain(sib: Step): CausalProofRequest {
  const req = smallDomainRequest(null)
  assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
  const [, ...rest] = req.ledger
  const anchor: Step = ['anchor', hop('owner', 'GET', ITEM, 200, item())]
  const round = [warmup, sib, anchor, ...rest.map((x): Step => [x.exchangeId, x])]
  const { priorRunExchanges, ledger } = split(round, [])
  return {
    ...req,
    ledger,
    crossTenant: {
      ...req.crossTenant,
      runWide: { ...req.crossTenant.runWide, priorRunExchanges },
    },
    plantedRow: { plaintext: MARKER, table: 'items', pk: { kind: 'string', value: 'it-1' } },
    effect: { ...req.effect, create: 'anchor' },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const confirms = (r: CausalProofFacadeResult): void =>
  assert.equal(r.ok, true, r.ok ? '' : JSON.stringify(r.unsat))
/** The reject's code and reason. */
const rejects = (r: CausalProofFacadeResult): string => {
  assert.equal(r.confirmed, false)
  if (r.ok) throw new Error('unreachable: a confirmed evaluation')
  return `${r.rejectCode}:${'cause' in r.unsat ? r.unsat.code : r.unsat.reason}`
}

describe('mergeRunLedger: one strictly sequenced run timeline', () => {
  const raw = (exchangeId: string, seq: number): RawFactExchangeInput => ({
    ...siblingRead[1],
    origin: ORIGIN,
    exchangeId,
    seq,
  })

  test('an interleaved read and write merge in ascending seq, stamps intact, and all of them seal', () => {
    const write: RawFactExchangeInput = {
      ...siblingWrite[1],
      origin: ORIGIN,
      exchangeId: 'p-write',
      seq: 5,
      sentOrder: 9,
      doneOrder: 10,
    }
    const prior = [raw('p-old', 0), raw('p-read', 3), write]
    const round = [raw('r-1', 2), raw('r-2', 4), raw('r-3', 8)]
    const merged = mergeRunLedger(prior, round)
    assert.ok(merged)
    assert.deepEqual(
      merged.map(x => x.exchangeId),
      ['p-old', 'r-1', 'p-read', 'r-2', 'p-write', 'r-3'],
    )
    assert.equal(merged[4], write, 'the fact itself, unrestamped')
    assert.deepEqual(
      [...(sealLedger(merged)?.arms.keys() ?? [])],
      merged.map(x => x.exchangeId),
    )
    assert.deepEqual(
      prior.map(x => x.seq),
      [0, 3, 5],
      'the inputs are not reordered',
    )
  })

  test('an empty prior run or round merges to the other list', () => {
    assert.deepEqual(mergeRunLedger([], [raw('r', 1)]), [raw('r', 1)])
    assert.deepEqual(mergeRunLedger([raw('p', 1)], []), [raw('p', 1)])
  })

  const ok = [raw('ok-1', 10), raw('ok-2', 20)]
  const malformed: readonly (readonly [string, readonly RawFactExchangeInput[]])[] = [
    ['unsorted', [raw('a', 5), raw('b', 3)]],
    ['a repeated seq', [raw('a', 3), raw('b', 3)]],
    ['a repeated exchange id', [raw('a', 3), raw('a', 4)]],
    ['a negative seq', [raw('a', -1)]],
    ['a fractional seq', [raw('a', 1.5)]],
    ['a NaN seq', [raw('a', Number.NaN)]],
    ['a seq the other list holds', [raw('a', 10)]],
    ['an exchange id the other list holds', [raw('ok-1', 11)]],
  ]
  for (const [name, bad] of malformed)
    test(`fails closed on either side: ${name}`, () => {
      assert.equal(mergeRunLedger(bad, ok), null)
      assert.equal(mergeRunLedger(ok, bad), null)
    })
})

describe('run-wide sealers: a sibling hop landing inside the round', () => {
  test('TP: an interleaved harmless read (served or refused) no longer unseals the run', () => {
    for (const sib of [null, siblingRead, siblingRefused]) {
      confirms(settle(deltaRequest(sib)))
      confirms(settle(smallDomainRequest(sib)))
    }
    confirms(settle(bracketRequest(null)))
    // The DB bracket admits only a refused read beside it: a served one may have mutated what the bracket reads.
    confirms(settle(bracketRequest(wire(STRANGER, 'GET', '/welcome', 404))))
    const served = rejects(settle(bracketRequest(wire(STRANGER, 'GET', '/welcome', 200))))
    assert.match(served, /:db_row_diff_window_intruded$/)
  })

  test('clean twin: an interleaved sibling write still vetoes the window', () => {
    const stale = 'causal_boundary_uncontrolled:control_state_stale'
    assert.equal(rejects(settle(deltaRequest(siblingWrite))), stale)
    assert.equal(rejects(settle(smallDomainRequest(siblingWrite))), stale)
    const share = wire(OWNER, 'POST', `/api/records/${PK}/shares`, 201)
    const db = rejects(settle(bracketRequest(share)))
    assert.match(db, /:db_row_diff_victim_wire_write$/)
  })

  test('host-planted row: an interleaved read before the anchor confirms, a tenant-wide grant there vetoes', () => {
    const poisoned = 'causal_effect_unwitnessed:planted_entity_pre_anchor_poisoned'
    for (const planted of [plantedDelta, plantedSmallDomain]) {
      confirms(settle(planted(siblingRead)))
      assert.equal(rejects(settle(planted(siblingOrgGrant()))), poisoned, planted.name)
    }
  })

  test('a prior run sharing a seq or an id with the round is ledger_unsealed at every sealer', () => {
    const unsealed = 'causal_spec_malformed:ledger_unsealed'
    const delta = deltaRequest(siblingRead)
    const small = smallDomainRequest(siblingRead)
    const db = bracketRequest(wire(STRANGER, 'GET', '/welcome', 200))
    assert.ok('crossTenant' in small)
    for (const clash of [{ seq: delta.ledger[0]!.seq }, { exchangeId: 'probe' }]) {
      const bad = (prior: readonly RawFactExchangeInput[]) => prior.map(x => ({ ...x, ...clash }))
      const runWide = <R extends CrossTenantDeltaRequest['runWide']>(r: R): R => ({
        ...r,
        priorRunExchanges: bad(r.priorRunExchanges),
      })
      assert.equal(rejects(settle({ ...delta, runWide: runWide(delta.runWide) })), unsealed)
      const crossTenant: typeof small.crossTenant = {
        ...small.crossTenant,
        runWide: runWide(small.crossTenant.runWide),
      }
      assert.equal(rejects(settle({ ...small, crossTenant })), unsealed)
      const dbClash = 'seq' in clash ? { seq: db.ledger[0]!.seq } : clash
      const priorRunExchanges = db.runWide.priorRunExchanges.map(x => ({ ...x, ...dbClash }))
      assert.equal(
        rejects(settle({ ...db, runWide: { ...db.runWide, priorRunExchanges } })),
        unsealed,
      )
    }
  })
})
