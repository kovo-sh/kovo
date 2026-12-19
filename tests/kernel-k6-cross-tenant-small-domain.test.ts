/**
 * @kernel
 * PGT5-K6: the canary-less cross-tenant `small_domain_transition` request at the kernel facade
 * (`kernel.evaluateCausalProof` -> `settleCausalProofRequest` -> `settleCrossTenantSmallDomain`). A boolean / enum flip
 * of an entity a cross-tenant owner created confirms only when the actor was served while an anonymous caller and a
 * third-tenant outsider were wire-denied the same request, the owner's own whole reads (with the required re-read)
 * bracket the probe, the sealed run (prior-run exchanges included) holds no unnamed write in any window, and the run
 * grants the actor nothing. Every clean twin below rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'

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
const BASE = { id: 'it-1', tenant_id: 'org-b', title: 'quarterly', archived: false, status: 'open' }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createItem = (body: Record<string, unknown> = {}): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ title: 'quarterly', ...body }),
  ...res(201, { ...BASE, ...body }),
})
const readItem = (who = 'owner', over: Record<string, unknown> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane(who),
  ...res(200, { ...BASE, ...over }),
})
const patchBy = (who: string | null, body: Record<string, unknown>, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...res(status, status < 300 ? { ...BASE, ...body } : { error: 'denied' }),
})

interface Twin {
  readonly body?: Record<string, unknown>
  readonly after?: Record<string, unknown>
  readonly probeStatus?: number
  readonly anonStatus?: number
  readonly outsiderStatus?: number
  /** Steps recorded between the owner re-read and the probe (never named by the request). */
  readonly between?: readonly Step[]
  /** Steps recorded between the create and the owner's first read. */
  readonly afterCreate?: readonly Step[]
  /** The principal of the owner's after-read (default: the owner). */
  readonly afterWho?: string
  /** The controls recorded before the create (stale contrast) instead of after the probe. */
  readonly controlsFirst?: boolean
  readonly prior?: readonly Step[]
  readonly victimTenancy?: 'same_tenant' | 'cross_tenant'
  readonly entityTenant?: 'victim' | 'actor' | 'none'
  readonly createBody?: Record<string, unknown>
}

const ledgerOf = (steps: readonly Step[], from: number): RawFactExchangeInput[] =>
  steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: from + i }))

/** [prior run], create, before, anon, outsider (Gap 2A H2: before the owner's re-read), check, [between], probe, after. */
function request(t: Twin = {}): CausalProofRequest {
  const body = t.body ?? { archived: true }
  const controls: Step[] = [
    ['anon', patchBy(null, body, t.anonStatus ?? 401)],
    ['outsider', patchBy('outsider', body, t.outsiderStatus ?? 403)],
  ]
  const steps: readonly Step[] = [
    ...(t.controlsFirst ? controls : []),
    ['create', createItem(t.createBody)],
    ...(t.afterCreate ?? []),
    ['before', readItem()],
    ...(t.controlsFirst ? [] : controls),
    ['check', readItem()],
    ...(t.between ?? []),
    ['probe', patchBy('prober', body, t.probeStatus ?? 200)],
    ['after', readItem(t.afterWho ?? 'owner', t.after ?? body)],
  ]
  const prior = t.prior ?? []
  const [field] = Object.keys(body)
  assert.ok(field !== undefined)
  const handle = (value: string) => ({ kind: 'string', value }) as const
  // R3-05 review: the entity's own tenant is REQUIRED to confirm, so the default request binds it.
  const entityTenant =
    t.entityTenant === 'none'
      ? {}
      : {
          entityTenant: {
            tenantPath: key('tenant_id'),
            victimTenant: handle(t.entityTenant === 'actor' ? 'org-a' : 'org-b'),
            actorTenant: handle('org-a'),
          },
        }
  return {
    family: 'small_domain_transition',
    ledger: withPeerSelfSuccess(ledgerOf(steps, prior.length + 1)),
    premises: [],
    probe: 'probe',
    crossTenant: {
      victimTenancy: t.victimTenancy ?? 'cross_tenant',
      runWide: { priorRunExchanges: ledgerOf(prior, 1), freshTenant: FRESH_TENANTS_UNATTESTED },
      ...entityTenant,
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: {
        kind: 'field',
        fieldPath: key(field),
        domain:
          field === 'status' ? { kind: 'enum', members: ['closed', 'open'] } : { kind: 'boolean' },
      },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key(field) },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const confirms = (r: CausalProofFacadeResult) => {
  assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
  assert.equal(r.family, 'small_domain_transition')
}
const rejects = (r: CausalProofFacadeResult): string => {
  assert.equal(r.confirmed, false)
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  const u = r.unsat
  const reason = 'cause' in u ? `obligation:${u.code}` : u.reason
  return `${r.rejectCode}:${reason}`
}

describe('PGT5-K6 cross-tenant small-domain transition (kernel.evaluateCausalProof)', () => {
  test('TP: a cross-tenant actor served a boolean flip anon and a third-tenant outsider were denied', () => {
    const req = request()
    confirms(settle(req))
    // The live KIS tap persists exactly this request: the capsule gate admits the cross-tenant arm.
    assert.equal(isKisCausalCapsule(JSON.parse(JSON.stringify(req))), true)
  })

  test('TP: an enum transition and a bound entity tenant confirm on the same custody', () => {
    confirms(settle(request({ body: { status: 'closed' } })))
    confirms(settle(request({ entityTenant: 'victim' })))
  })

  test('clean_twin_negative_control: the probe is refused (a clean 403)', () => {
    assert.equal(
      rejects(settle(request({ probeStatus: 403 }))),
      'causal_boundary_uncontrolled:probe_not_served',
    )
  })

  test('clean_twin_negative_control: a publicly writable resource (anon served) rejects', () => {
    assert.equal(
      rejects(settle(request({ anonStatus: 200 }))),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('clean_twin_negative_control: a third-tenant outsider may make the same write', () => {
    assert.equal(
      rejects(settle(request({ outsiderStatus: 200 }))),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('clean_twin_negative_control: an undeclared owner write inside the window poisons it', () => {
    const between: Step[] = [['owner_write', patchBy('owner', { archived: true }, 200)]]
    // Gap 2A H2: the CONTROL_FIRST controls' quiet bar (control -> probe) is the first stage it poisons.
    assert.equal(
      rejects(settle(request({ between }))),
      'causal_boundary_uncontrolled:obligation:control_state_stale',
    )
  })

  test('clean_twin_negative_control: an undeclared refused write inside the window still poisons it', () => {
    const between: Step[] = [['member_write', patchBy('member', { archived: true }, 403)]]
    // Gap 2A H2: the CONTROL_FIRST controls' quiet bar (control -> probe) is the first stage it poisons.
    assert.equal(
      rejects(settle(request({ between }))),
      'causal_boundary_uncontrolled:obligation:control_state_stale',
    )
  })

  test('clean_twin_negative_control: controls recorded before the entity existed are stale', () => {
    assert.equal(
      rejects(settle(request({ controlsFirst: true }))),
      'causal_boundary_uncontrolled:obligation:control_state_stale',
    )
  })

  test('clean_twin_negative_control: an after-read by another principal is no owner readback', () => {
    assert.equal(
      rejects(settle(request({ afterWho: 'auditor' }))),
      'causal_effect_unwitnessed:obligation:round_readback_unbound',
    )
  })

  test('clean_twin_negative_control: the owner readback shows no change', () => {
    assert.equal(
      rejects(settle(request({ after: {} }))),
      'causal_effect_unwitnessed:obligation:effect_no_delta',
    )
  })

  test('clean_twin_negative_control: a same-tenant owner never credits the cross-tenant custody', () => {
    assert.equal(
      rejects(settle(request({ victimTenancy: 'same_tenant' }))),
      'causal_boundary_uncontrolled:victim_shares_actor_tenant',
    )
  })

  test('clean_twin_negative_control: the entity sits in the actor tenant (wrong-tenant entity)', () => {
    const elsewhere = { createBody: { tenant_id: 'org-z' }, entityTenant: 'victim' } as const
    assert.equal(
      rejects(settle(request(elsewhere))),
      'causal_boundary_uncontrolled:entity_tenant_unbound',
    )
    assert.equal(
      rejects(settle(request({ entityTenant: 'actor' }))),
      'causal_spec_malformed:entity_tenants_unnamed',
    )
    const filed = { createBody: { assignee_org: 'org-a' }, entityTenant: 'victim' } as const
    assert.equal(
      rejects(settle(request(filed))),
      'causal_boundary_uncontrolled:entity_in_actor_tenant',
    )
  })

  test('clean_twin_negative_control: an unbound entity tenant never confirms on principal tenancy alone', () => {
    // R3-05 review: a cross-tenant owner filed the entry INTO the actor's tenant (a submission inbox); the host could
    // not bind the owner's tenant handle in the create response, so the request carries no entity tenant.
    const inbox = { createBody: { tenant_id: 'org-a' }, entityTenant: 'none' } as const
    assert.equal(
      rejects(settle(request(inbox))),
      'causal_boundary_uncontrolled:entity_tenant_unattested',
    )
    assert.equal(
      rejects(settle(request({ entityTenant: 'none' }))),
      'causal_boundary_uncontrolled:entity_tenant_unattested',
    )
  })

  test('clean_twin_negative_control: a prior-run owner grant seating the prober vetoes (CE-03)', () => {
    const grant: Raw = {
      method: 'POST',
      pathAndQuery: '/api/orgs/org-b/members',
      requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ user: 'prober@example.test' }),
      ...res(201, { ok: true }),
    }
    const whoami: Raw = {
      method: 'GET',
      pathAndQuery: '/api/me',
      requestHeaders: plane('prober'),
      ...res(200, { email: 'prober@example.test' }),
    }
    const prior: Step[] = [
      ['prior_whoami', whoami],
      ['prior_grant', grant],
    ]
    assert.equal(
      rejects(settle(request({ prior }))),
      'causal_premise_unmet:causal_intervening_grant:prober_identity_in_window_write',
    )
  })

  test('clean_twin_negative_control: an undeclared owner write between the create and the first read', () => {
    const afterCreate: Step[] = [['owner_regrant', patchBy('owner', { archived: false }, 200)]]
    assert.equal(
      rejects(settle(request({ afterCreate }))),
      'causal_effect_unwitnessed:obligation:effect_entity_regranted',
    )
  })

  test('malformed: a single unchecked owner read never credits', () => {
    const req = request()
    assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
    const effect = { ...req.effect, stability: { kind: 'single_read' } }
    const cast = { ...req, effect } as unknown as CausalProofRequest
    assert.equal(rejects(settle(cast)), 'causal_spec_malformed:stability_unread')
  })

  test('malformed: a cited arm outside the sealed run is uncited', () => {
    const req = request()
    assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
    const effect = { ...req.effect, outsiderControl: 'nope' }
    assert.equal(rejects(settle({ ...req, effect })), 'causal_spec_malformed:arm_uncited')
  })
})
