/**
 * GEN10-W2: own-ID alias / slug binding through the pure k2 `bindOwnIdAlias` (`object-binding-graph.ts`).
 *
 * A victim object whose owner-attested creation / readback response carries its canonical id AND an own-ID alias (a
 * URL slug) as direct scalar members of ONE canary-bearing record binds a cross-tenant probe addressing the alias,
 * only when the alias first-sights as the owner's own server mint on that very exchange (never requester-supplied,
 * public, multi-slot or multi-principal) and the complete response reads losslessly. Rejecting FP bypass pins:
 * cross-tenant collision, prober-supplied alias, truncated owner response. Positive pin: a clean slug probe confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { VICTIM_NODE_PORT } from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import { victimNodeBinding } from '../src/server/kernel/support/tenancy-graph-binding.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const CANARY = 'kovo_tc_5b1e9d3f7a2c4e6b8d0f1a3c5e7b9d2f'
const SLUG = 'p-8f3k2q-launch-plan'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', auth: 'Bearer parity-owner-a-token' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', auth: 'Bearer parity-member-b-token' }
const STRANGER = { persona: 'member_c', tenant: 'tenant-c', auth: 'Bearer parity-member-c-token' }
type Who = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    json = undefined
  }
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4010',
    method,
    path,
    query: {},
    requestHeaders: {
      ...(who ? { authorization: who.auth } : {}),
      ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    // Host custody records the raw request wire text (a pre-parsed record never decodes for first sight).
    ...(requestBody !== undefined ? { requestBody: JSON.stringify(requestBody) } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who ? 'member' : null,
  }
}

const record = (over: Record<string, unknown> = {}) => ({
  id: 41,
  slug: SLUG,
  title: CANARY,
  ...over,
})

interface Scenario {
  readonly setup?: TenancyCanaryExchange
  readonly probe?: TenancyCanaryExchange
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly controls?: readonly TenancyCanaryExchange[]
}

function input(s: Scenario = {}): TenancyCanaryInput {
  const setup =
    s.setup ?? ex('setup', 2, OWNER, 'POST', '/api/posts', 201, record(), { title: CANARY })
  const probe = s.probe ?? ex('prb', 4, PROBER, 'GET', `/api/posts/${SLUG}`, 200, record())
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [
      ex('anon', 5, null, 'GET', `/api/posts/${SLUG}`, 401, { error: 'unauthorized' }),
    ],
    // The B10a audience witness: a named third tenant's post-probe denial of the exact slug address.
    controlExchanges: s.controls ?? [
      ex('stranger', 6, STRANGER, 'GET', `/api/posts/${SLUG}`, 404, { error: 'not_found' }),
    ],
    transcript: s.transcript ?? [],
    priorRunGrants: [],
  }
}

/** The k2 victim-node binding's own-ID alias edge, over the same sealed pool the oracle reads (`null`: none). */
function aliasOf(s: Scenario = {}): string | null {
  const i = input(s)
  const pool = [i.victimSetupExchange!, i.probeExchange, ...i.anonExchanges!]
  pool.push(...i.controlExchanges!, ...i.transcript!)
  const graph = buildOracleFactGraph(pool)
  const setup = i.victimSetupExchange!
  const node = {
    anchor: setup,
    mintedFactKey: oracleFactId(setup),
    fallbackId: null,
    pending: pool,
    priorRun: buildOracleFactGraph([]),
    dbCreate: { kind: 'unattested' as const },
  }
  const shape = { isBaseline: false, unauth: false, peer: false }
  const bind = victimNodeBinding(graph, i, node, shape, VICTIM_NODE_PORT)
  if (bind.kind === 'refuted') return null
  assert.equal(bind.id, '41')
  if (bind.audience === 'exact') {
    assert.deepEqual(bind.ownIds, ['41'])
    return null
  }
  assert.equal(bind.audience, 'own_id_alias')
  assert.deepEqual(bind.vetoIds, ['41', bind.ownIds[1]])
  return bind.ownIds[1] ?? null
}

const run = (s: Scenario = {}) => evaluateTenancyCanary(input(s))

test('positive: owner create establishes (id, slug); a cross-tenant slug probe binds and confirms', () => {
  assert.equal(aliasOf(), SLUG)
  const v = run()
  assert.equal(v.confirmed, true, v.reason)
})

test('FP: the same slug on another tenant object (sighted before the probe) never binds', () => {
  for (const seq of [1, 3]) {
    const s = {
      transcript: [
        ex('stranger_own', seq, STRANGER, 'GET', '/api/posts/mine', 200, {
          id: 77,
          slug: SLUG,
          title: 'stranger draft',
        }),
      ],
    }
    assert.equal(aliasOf(s), null, `stranger sighting at seq ${seq}`)
    assert.equal(run(s).confirmed, false, `stranger sighting at seq ${seq}`)
  }
})

test('FP: a prober-supplied slug (sent before any owner response showed it) never binds', () => {
  const s = {
    transcript: [
      ex('prober_sent', 1, PROBER, 'POST', '/api/drafts', 201, { ok: 1 }, { slug: SLUG }),
    ],
  }
  assert.equal(aliasOf(s), null)
  assert.equal(run(s).confirmed, false)
})

test('FP: an owner-chosen slug echoed from the create request is requester-supplied, never an alias mint', () => {
  const setup = ex('setup', 2, OWNER, 'POST', '/api/posts', 201, record(), {
    title: CANARY,
    slug: SLUG,
  })
  // The alias edge refuses it; the oracle's verdict then rests only on its pre-existing seed-collection path.
  assert.equal(aliasOf({ setup }), null)
})

test('FP: a truncated owner response carrying the alias fails closed', () => {
  const full = ex('setup', 2, OWNER, 'POST', '/api/posts', 201, record(), { title: CANARY })
  const declared = String((full.responseBody ?? '').length + 64)
  const setup = {
    ...full,
    responseHeaders: { ...full.responseHeaders, 'content-length': declared },
  }
  assert.equal(aliasOf({ setup }), null)
  assert.equal(run({ setup }).confirmed, false)
})

test('FP: no post-probe named third-tenant denial of the slug address leaves the audience unscoped', () => {
  const v = run({ controls: [] })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'collection_audience_unscoped', v.reason)
})

test('FP: a probe record that does not repeat the (id, slug) pair never binds the alias', () => {
  const probe = ex('prb', 4, PROBER, 'GET', `/api/posts/${SLUG}`, 200, {
    slug: SLUG,
    title: CANARY,
  })
  assert.equal(aliasOf({ probe }), null)
  assert.equal(run({ probe }).confirmed, false)
})

test('FP: two owner-record members addressed by one probe are ambiguous and never bind', () => {
  const twin = record({ handle: 'h-9x2m' })
  const setup = ex('setup', 2, OWNER, 'POST', '/api/posts', 201, twin, { title: CANARY })
  const probe = ex('prb', 4, PROBER, 'GET', `/api/posts/${SLUG}/h-9x2m`, 200, twin)
  assert.equal(aliasOf({ setup, probe }), null)
  assert.equal(run({ setup, probe }).confirmed, false)
})

test('FP: a bearer capability alias (a third tenant holding it is served too) never confirms', () => {
  const served = ex('stranger', 6, STRANGER, 'GET', `/api/posts/${SLUG}`, 200, record())
  assert.equal(run({ controls: [served] }).confirmed, false)
})
