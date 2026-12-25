/**
 * Rung 1 (`$0`, no network, unmocked readers): a form write redirected to the nested collection it landed in
 * (`POST /items -> 303 /projects/7/items`) reaches source review through both advisory readers, lead intake and the
 * thin wire. Its clean twins (a locale or mount prefix, a trailing-slash fold, a login sink, another origin) reach
 * neither, and the kernel's own Post-Redirect-Get reading still refuses every prefixed path.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { exchangeIsPostRedirectGet } from '../src/server/protocol/wire-outcome.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { outcomeExchangeOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const REASON = 'missing_role_restriction_premise'

interface Bounce {
  readonly location: string
  readonly status?: number
  readonly path?: string
  readonly body?: string
  readonly query?: Record<string, string>
}

const probeOf = (b: Bounce): KisFact => ({
  exchangeId: 'probe',
  seq: 1,
  origin: ORIGIN,
  method: 'POST',
  path: b.path ?? '/items',
  ...(b.query === undefined ? {} : { query: b.query }),
  requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
  requestBody: b.body ?? 'name=a',
  status: b.status ?? 303,
  responseHeaders: { location: b.location },
  actorPersona: 'member_a',
  actorTenant: 't-a',
  actorRole: 'member',
  isAnonymous: false,
})

/** The sealed rejected round: the probe, and the same write refused to an anonymous caller. */
function sealed(probe: KisFact): KernelInputSnapshotV1 {
  const anon: KisFact = {
    ...probe,
    exchangeId: 'anon',
    seq: 0,
    status: 401,
    responseHeaders: {},
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    isAnonymous: true,
  }
  const base = exportSnapshotOf([anon, probe], 'probe')
  return {
    ...base,
    oracle: 'intra_tenant_rbac',
    reasonCode: REASON,
    claims: { ...base.claims, anonControls: ['anon'] },
    verdict: { confirmed: false, reasonCode: REASON, rejectedBy: REASON, reason: 'x' },
  }
}

function read(b: Bounce) {
  const probe = probeOf(b)
  const snapshot = sealed(probe)
  const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
  return {
    wire: wire.kind === 'refused' ? wire.reason : wire.kind,
    leads: selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] }).leads.length,
    kernelPrg: exchangeIsPostRedirectGet(outcomeExchangeOf(probe)),
  }
}

describe('a write redirected to a path that ends in its own request path', () => {
  const NESTED: readonly Bounce[] = [
    { location: '/projects/7/items' },
    { location: '/projects/7/items', status: 302 },
    { location: `${ORIGIN}/projects/7/items/` },
    { location: '/orgs/3/projects/7/items' },
    { location: '/projects/0b9f2c1e-7a34-4c55-9e0d-3f1b2a6c8d47/items' },
    { location: '/projects/apollo/items', body: 'project=apollo&name=a' },
    { location: '/projects/7/items?tab=1', query: { tab: '1' } },
  ]
  for (const b of NESTED)
    test(`TP: ${b.status ?? 303} ${b.location} is reviewed from source`, () => {
      assert.deepEqual(read(b), { wire: 'source_only', leads: 1, kernelPrg: false })
    })

  const CLEAN: readonly Bounce[] = [
    { location: '/en/items' },
    { location: '/en/items', body: 'lang=en&name=a' },
    { location: '/app/en/items' },
    { location: '/projects/apollo/items' },
    { location: '/en/123/items/add/', path: '/123/items/add/' },
    { location: '/projects/7/items/', path: '/projects/7/items' },
    { location: '/projects/7/Items', path: '/projects/7/items' },
    { location: '/projects/7/items', status: 307 },
    { location: '/login?next=/projects/7/items' },
    { location: 'http://other.test/projects/7/items' },
  ]
  for (const b of CLEAN)
    test(`clean twin: ${b.path ?? '/items'} -> ${b.status ?? 303} ${b.location} (${b.body ?? 'name=a'})`, () => {
      assert.deepEqual(read(b), { wire: 'probe_not_served', leads: 0, kernelPrg: false })
    })
})
