/**
 * A `mutationCanary` beside a non-AuthZ mint keeps a universal write round's AuthZ candidates (hermetic, `$0`, < 1s).
 *
 * `mutationCanary` is the only mint an intra-tenant RBAC (bfla / field-mask) or secondary-FK write requires. A round
 * holding it plus any `NON_AUTHZ_PREMISE_MINTS` mint (OOB, math, boolean) once counted as naming a non-AuthZ claim alone,
 * which vetoed every AuthZ candidate and the pre-probe arm intent. Both AuthZ canaries now exempt the round alike; the
 * non-AuthZ mint alone still suppresses AuthZ (the clean side of the same contract).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  exclusiveNonAuthzMintOf,
  hasExclusiveNonAuthzMint,
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  sealedRoundFactsOf,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { recordedProbeIntentOf } from '../src/server/verify/coding-prove/prove-universal-intent.ts'

/** SYNTHETIC exchange of one same-tenant persona on a fixture route. */
const hop = (seq: number, method: string, persona: string, role: string, roleTag?: string) =>
  ({
    exchangeId: `x${seq}`,
    seq,
    method,
    origin: 'http://127.0.0.1:1',
    path: '/fixture-a/settings',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:1/fixture-a/settings',
    requestHeaders: {},
    responseHeaders: {},
    responseBody: '',
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: role,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
  }) as unknown as RecordedProveExchange

/** SYNTHETIC single-tenant write round: an admin writes, then a member sends the marked POST probe. */
function writeRoundOf(kinds: readonly string[]) {
  const probe = hop(2, 'POST', 'bob', 'member', 'probe')
  const state = {
    settlementIntent: { kind: 'universal' } as const,
    canaries: [],
    mints: new Map(kinds.map((kind, i) => [`h${i}`, { handle: `h${i}`, kind, plaintext: kind }])),
    oobMints: [],
    browserExecNonces: [],
    webauthnMints: [],
    settleSeries: [],
    exchanges: [hop(1, 'POST', 'alice', 'admin'), probe],
    proveCalls: [
      {
        probe: 'x2',
        control: null,
        setup: null,
        witness: { kind: 'none' },
        twins: { kind: 'none' },
      },
    ],
  } as const
  const facts = sealedRoundFactsOf(
    state,
    new Map([
      ['alice', { authenticated: true }],
      ['bob', { authenticated: true }],
    ]),
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    NO_CLAIM_FACTS,
    SILENT_HOST_SENSORS,
  )
  const intent = recordedProbeIntentOf(
    state as unknown as Parameters<typeof recordedProbeIntentOf>[0],
    probe,
  )
  return { facts, intent }
}

const NON_AUTHZ = ['oobCanary', 'mathChallenge', 'booleanPair', 'booleanOperands', 'timingDose']

describe('a mutationCanary beside a non-AuthZ mint keeps the AuthZ write route', () => {
  it('every non-AuthZ mint beside a mutationCanary admits intra_tenant_rbac and its arm intent', () => {
    for (const kind of NON_AUTHZ) {
      assert.ok(NON_AUTHZ_PREMISE_MINTS.has(kind), kind)
      const { facts, intent } = writeRoundOf(['mutationCanary', kind])
      assert.equal(hasExclusiveNonAuthzMint(facts), false, kind)
      assert.equal(GENERATED_ROUTE_CAN_SETTLE['intra_tenant_rbac']!(facts), true, kind)
      assert.deepEqual(intent, { kind: 'intra_tenant_rbac' }, kind)
    }
  })

  it('the non-AuthZ mint alone still suppresses the AuthZ candidates (clean side)', () => {
    for (const kind of NON_AUTHZ) {
      const { facts, intent } = writeRoundOf([kind])
      assert.equal(hasExclusiveNonAuthzMint(facts), true, kind)
      assert.equal(GENERATED_ROUTE_CAN_SETTLE['intra_tenant_rbac']!(facts), false, kind)
      assert.deepEqual(intent, { kind: 'none', reason: 'non_authz_mint' }, kind)
    }
  })

  it('either AuthZ canary exempts a round; neither present with a non-AuthZ mint does not', () => {
    const nonAuthz = new Set(['oobCanary'])
    assert.equal(exclusiveNonAuthzMintOf(new Set(['oobCanary', 'mutationCanary']), nonAuthz), false)
    assert.equal(exclusiveNonAuthzMintOf(new Set(['oobCanary', 'victimCanary']), nonAuthz), false)
    assert.equal(exclusiveNonAuthzMintOf(new Set(['oobCanary']), nonAuthz), true)
    assert.equal(exclusiveNonAuthzMintOf(new Set(['mutationCanary']), nonAuthz), false)
  })
})
