/**
 * c111 locked override (Rung 1, <1s, $0): a post-delete 404 control never settles an `existence` transition.
 *
 * On an `existence` small-domain transition the probe is the delete. A write control (anonymous / third-tenant) sent
 * after the delete answers `404` because the row is gone, not because the boundary denied it. Gap 2A H2 subsumes the
 * former `postDeleteNotFoundControl` guard: every unsafe small-domain denial arm must be CONTROL_FIRST (strictly before
 * the probe, followed by the owner's post-control re-read), so any post-probe control fails `control_after_probe`
 * whatever its status, on an existence or a field target alike.
 *
 * End to end (`kernel.evaluateCausalProof`): the post-delete FP rejects. CC-R3 lifted `OWN_TARGET_DELTA` off the REST
 * custody bar (a credited 404 readback now binds), so H2 rejects the existence shape too; the field shape pins its code.
 *
 * Defensive QA verification only: in-process sealed fixtures, no network.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ITEM = '/api/items/it-1'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createItem: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly' }),
  ...res(201, BASE),
}
const readItem = (status = 200): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(status, status === 200 ? BASE : { error: 'not_found' }),
})
const deleteBy = (who: string | null, status: number): Raw => ({
  method: 'DELETE',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ archived: true }),
  ...res(status, status < 300 ? { deleted: true, id: 'it-1' } : { error: 'not_found' }),
})
const patchBy = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ archived: true }),
  ...res(status, status < 300 ? { ...BASE, archived: true } : { error: 'not_found' }),
})

const ledgerOf = (steps: readonly Step[]): RawFactExchangeInput[] =>
  steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 }))

interface Shape {
  readonly target: 'existence' | 'field'
  /** Where the 404 write controls sit: after the probe (post-delete) or between the re-read and the probe. */
  readonly controls: 'after_probe' | 'before_probe'
}

/** create, before, check, [controls], probe, after, [controls]. */
function request(s: Shape): CausalProofRequest {
  const existence = s.target === 'existence'
  const write = existence ? deleteBy : patchBy
  const controls: Step[] = [
    ['anon', write(null, 404)],
    ['outsider', write('outsider', 404)],
  ]
  const steps: readonly Step[] = [
    ['create', createItem],
    ['before', readItem()],
    ['check', readItem()],
    ...(s.controls === 'before_probe' ? controls : []),
    ['probe', write('prober', 200)],
    [
      'after',
      existence ? readItem(404) : { ...readItem(), ...res(200, { ...BASE, archived: true }) },
    ],
    ...(s.controls === 'after_probe' ? controls : []),
  ]
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: ledgerOf(steps),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: handle('org-b'),
        actorTenant: handle('org-a'),
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: existence
        ? { kind: 'existence' }
        : { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('c111 post-delete 404 guard (kernel.evaluateCausalProof)', () => {
  test('FP: anonymous and outsider DELETE 404s sent after the delete never confirm an existence transition', () => {
    const r = settle(request({ target: 'existence', controls: 'after_probe' }))
    assert.equal(r.confirmed, false)
    assert.equal(r.ok, false)
    assert.equal(verdictOf(r), 'causal_boundary_uncontrolled:obligation:control_after_probe')
  })
  test('Gap 2A H2: post-probe write controls fail closed on any target (control_after_probe)', () => {
    const r = settle(request({ target: 'field', controls: 'after_probe' }))
    assert.equal(verdictOf(r), 'causal_boundary_uncontrolled:obligation:control_after_probe')
  })
})

describe('R3-05: r305-sdkv2-post-delete-404-fp corpus sealer pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-sdkv2-post-delete-404-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: false }
    }[]
  }
  test('a rejecting FP case with a rejecting FP sealer pin', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp' && !p.expected.confirmed))
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = settle(pin.request)
      assert.equal(r.confirmed, pin.expected.confirmed)
      assert.equal(r.ok, false)
    })
})
