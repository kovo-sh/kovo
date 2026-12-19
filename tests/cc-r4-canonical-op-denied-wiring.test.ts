/**
 * @kernel
 * CC-R4 (Item 3, `CC-K3-2T-HOLD: a`): `canonical_op_denied` end to end at the kernel facade
 * (`kernel.evaluateCausalProof` -> the cited small-domain sealer -> `settleCrossTenantSmallDomain`). The cited outsider
 * names its capability twin (`outsiderPeerOwn`: the same third-tenant peer served the same write on its own object), so
 * the twin is no window poisoner and never write-quiet against the probe, yet it always precedes the probe and the
 * owner's post-control re-read. Every clean twin below rejects (0 FP); 2T-1 / 2T-2 stay on the Bedrock hold
 * (`tests/cc-r3-k3-canonical-op-denied.test.ts`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ITEM = '/api/items/41'
const PEER_ITEM = '/api/items/97'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = { id: 41, tenant_id: 'org-b', title: 'quarterly', archived: false }
const BODY = { archived: true }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const create: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly' }),
  ...res(201, BASE),
}
const read = (over: Record<string, unknown> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(200, { ...BASE, ...over }),
})
const patch = (who: string | null, path: string, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(BODY),
  ...res(
    status,
    status < 300 ? { ...BASE, id: Number(path.split('/').pop()), ...BODY } : { error: 'denied' },
  ),
})

export type Slot = 'before_create' | 'in_grant_window' | 'after_check' | 'after_probe'
export interface Twin {
  /** Where the capability twin sits in host order (default: before the owner's create, outside every window). */
  readonly at?: Slot
  /** The twin's principal (default: the denied outsider) and its status (default: served). */
  readonly peerWho?: string
  readonly peerStatus?: number
  /** Cite the twin as `outsiderPeerOwn` (default) or leave the outsider a bare `peer_denied`. */
  readonly cite?: 'canonical' | 'bare'
  readonly probeStatus?: number
}

export function request(t: Twin = {}): CausalProofRequest {
  const at = t.at ?? 'before_create'
  // A foreign twin leaves the denial its own uncited session-capability custody (after the readback), so the reject
  // below is the capability binding itself, never the forgery plane.
  const custody = (xs: RawFactExchangeInput[]) =>
    t.peerWho === undefined ? xs : withPeerSelfSuccess(xs, ['outsider'])
  const own: Step = ['peerOwn', patch(t.peerWho ?? 'outsider', PEER_ITEM, t.peerStatus ?? 200)]
  const slot = (s: Slot): Step[] => (at === s ? [own] : [])
  const steps: readonly Step[] = [
    ...slot('before_create'),
    ['create', create],
    ['before', read()],
    ['anon', patch(null, ITEM, 401)],
    ['outsider', patch('outsider', ITEM, 403)],
    ...slot('in_grant_window'),
    ['check', read()],
    ...slot('after_check'),
    ['probe', patch('prober', ITEM, t.probeStatus ?? 200)],
    ...slot('after_probe'),
    ['after', read(BODY)],
  ]
  const handle = (value: string) => ({ kind: 'string', value }) as const
  return {
    family: 'small_domain_transition',
    ledger: custody(
      steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    ),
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
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      ...((t.cite ?? 'canonical') === 'canonical' ? { outsiderPeerOwn: 'peerOwn' } : {}),
      otherWrites: [],
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const rejects = (r: CausalProofFacadeResult): string => {
  assert.equal(r.confirmed, false)
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('CC-R4 Item 3: a cited canonical_op_denied outsider settles end to end', () => {
  test('TP: a cited twin before the create confirms (ordered, never write-quiet against the create or probe)', () => {
    const r = settle(request())
    assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
    assert.equal(r.family, 'small_domain_transition')
  })

  test('parity: the canonical outsider is never weaker than the bare peer_denied on the same ledger', () => {
    const bare = settle(request({ cite: 'bare' }))
    assert.equal(bare.ok, true, JSON.stringify(bare.ok ? null : bare.unsat))
    for (const at of ['in_grant_window', 'after_check', 'after_probe'] as const)
      for (const cite of ['canonical', 'bare'] as const) rejects(settle(request({ at, cite })))
  })
})

describe('CC-R4 Item 3: clean twins of the canonical outsider never confirm (0 FP)', () => {
  test('FP: a served twin inside the anchor..probe window stays a grant_window_write', () => {
    assert.match(rejects(settle(request({ at: 'in_grant_window' }))), /grant_window_write/)
  })

  test('FP: a twin after the owner re-read (before the probe) misses the post-control re-read', () => {
    assert.match(rejects(settle(request({ at: 'after_check' }))), /post_control_re_read_missing/)
  })

  test('FP: a twin after the probe may seat the observed flip: control_after_probe', () => {
    assert.match(rejects(settle(request({ at: 'after_probe' }))), /control_after_probe/)
  })

  test('FP: a twin sent by another principal witnesses no capability of the denied peer', () => {
    assert.match(rejects(settle(request({ peerWho: 'stranger' }))), /peer_capability_unbound/)
  })

  test('FP: a role-gated peer (its own-object write refused too) witnesses no capability', () => {
    assert.match(rejects(settle(request({ peerStatus: 403 }))), /causal_boundary_uncontrolled/)
  })

  test('FP: a refused probe never confirms', () => {
    rejects(settle(request({ probeStatus: 403 })))
  })
})

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
const CORPUS = 'tests/parity/corpus/r305-cc-r4-canonical-op-denied-fp.json'

describe(`CC-R4 Item 3: ${CORPUS} sealer pins`, () => {
  const corpus = JSON.parse(readFileSync(new URL(`../${CORPUS}`, import.meta.url), 'utf8')) as {
    readonly causalSealerPins: readonly SealerPin[]
  }
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side.toUpperCase()}: ${pin.id}`, () => {
      const r = settle(pin.request)
      assert.equal(r.confirmed, pin.expected.confirmed, JSON.stringify(r.ok ? null : r.unsat))
      if (!pin.expected.confirmed)
        assert.equal(rejects(r), `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
})
