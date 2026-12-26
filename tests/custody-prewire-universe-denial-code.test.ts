/**
 * Pre-wire persona custody (hermetic, no network): each shield refuses a live hop under its own `CustodyDenialCode`,
 * whose diagnostic the seam refusal hands to the agent, and none of them judges a hop dialed into a lab fork.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  type CustodyDenialCode,
  custodyDenialOf,
} from '../src/server/boundary/transport/persona-principal-vetoes.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'

const RUN = 'run-universe'
const ORIGIN = 'http://127.0.0.1:4100'
const LIVE = egressUniverseOf(null)
const FORK = egressUniverseOf({ forkId: 'fork-a' })
const OWN_PATH = '/api/users/u-ada'

type Custody = Parameters<typeof custodyDenialOf>[0]
type Hop = Parameters<typeof custodyDenialOf>[2]

const hopOf = (over: Partial<Hop> = {}): Hop => ({
  ...{ runKey: RUN, handle: 'ada', universe: LIVE, lane: null, isolated: false },
  ...{ method: 'PATCH', origin: ORIGIN, pathname: OWN_PATH },
  template: `${ORIGIN}\0/api/users/*\0PATCH`,
  ...over,
})

/** What each custody ledger answers; by default none of them holds anything against the hop. */
interface Held {
  readonly brick?: string
  readonly route?: string
  readonly own?: string
  readonly degraded?: string
  readonly proving?: boolean
  readonly sessionEnding?: boolean
}

function judge(held: Held, hop: Hop) {
  let fenceAsked = 0
  const shared = new Set(held.sessionEnding ? ['ada'] : [])
  const addressed = () => ({ kind: 'addressed', handle: 'ada' }) as const
  const custody: Custody = {
    selfPrincipals: {
      sharedPrincipalAddressedBy: addressed,
      ownPrincipalMutationDenial: () => held.own ?? null,
    },
    isolatedPrincipals: {
      principalAddressedBy: addressed,
      ownPrincipalMutationDenial: () => null,
    },
    leases: {
      activeProofHandles: () => new Set(held.proving ? ['ada'] : []),
      sessionEndingShared: () => shared,
    },
    selfBrickDenial: () => held.brick ?? null,
  }
  const routes = { sharedRouteDenial: () => held.route ?? null }
  const denial = custodyDenialOf(custody, routes, hop, {}, () => {
    fenceAsked++
    return held.degraded ?? null
  })
  return { denial, fenceAsked }
}

const SHIELDS: Readonly<Record<CustodyDenialCode, { held: Held; hop?: Partial<Hop> }>> = {
  self_brick_quarantined: { held: { brick: `Quarantined: PATCH ${ORIGIN}\0/api/users/* bricked` } },
  shared_route_quarantined: {
    held: { route: `Quarantined: PATCH ${ORIGIN}\0/api/users/* killed` },
  },
  own_principal_mutation: { held: { own: 'mutates its OWN principal' } },
  lane_isolation: { held: { proving: true }, hop: { lane: 'admin_mutation' } },
  session_ending_shared_principal: { held: { sessionEnding: true }, hop: { handle: null } },
  persona_degraded: { held: { degraded: 'persona "ada" is degraded' } },
}

describe('custody denial codes', () => {
  for (const [code, { held, hop }] of Object.entries(SHIELDS))
    test(`${code}: a live hop is refused with its diagnostic, a fork hop is admitted`, () => {
      const { denial } = judge(held, hopOf(hop))
      assert.ok(denial)
      assert.equal(denial.code, code)
      assert.ok(!denial.message.includes('\0'), 'a route key never leaks its separators')
      const cause = new BrokerDenied(denial.message, denial.code)
      const refusal = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, denial.code, cause)
      assert.equal(refusal.message, `BROKER_DENIED (${code}): ${ORIGIN} — ${denial.message}`)

      // The fork twin never even asks the degraded fence, whose half-open slot belongs to the live account.
      const fork = judge(held, hopOf({ ...hop, universe: FORK }))
      assert.deepEqual(fork, { denial: null, fenceAsked: 0 })
    })

  test('clean twin: a live hop no ledger holds anything against is admitted', () => {
    assert.deepEqual(judge({}, hopOf()), { denial: null, fenceAsked: 1 })
  })

  test('a refusal outside the custody codes stays terse', () => {
    for (const code of ['exchange_hop_refused', 'toString']) {
      const cause = new BrokerDenied('internal text', code)
      const refusal = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, code, cause)
      assert.equal(refusal.message, `BROKER_DENIED (${code}): ${ORIGIN}`)
    }
  })
})

test('a self-escalation write reaches the fork while the live account stays shielded', () => {
  const custody = new PersonaAuthCustody()
  for (const handle of ['ada', 'bob'])
    custody.selfPrincipals.observe(
      { runKey: RUN, handle, origin: ORIGIN, pathAndQuery: '/api/me', method: 'GET', status: 200 },
      { body: JSON.stringify({ id: `u-${handle}` }), mediaType: 'application/json' },
      { event: () => assert.fail('no truncation') },
    )
  for (const isolated of [false, true]) {
    const live = custody.preWireDenial(hopOf({ isolated }), {}, 0)
    assert.equal(live?.code, 'own_principal_mutation')
    assert.equal(custody.preWireDenial(hopOf({ isolated, universe: FORK }), {}, 0), null)
  }
  const peer = hopOf({ pathname: '/api/users/u-bob' })
  assert.equal(custody.preWireDenial(peer, {}, 0), null)
  custody.disposeRun(RUN)
})
