/**
 * Proof (P1 candidate `golden-arch-t4-live-arm-identity-dropped`): the live tenancy round view (`roundKernelView`)
 * must carry each hop's broker-sealed arm identity (`liveFactArmIdentityOf`, as the oob / step-up / protocol arm
 * builders do), so the peer-isolation request-plane binding (`sameRequestPlane`, `same_principal`) relates the two
 * arms on their attested atoms instead of reading both as the pre-W1 legacy record.
 *
 *   - TP: the peer's collection baseline rides jar cookie `current_org=B`, its probe rides the SAME vault credential
 *     with `current_org=A` (identical script header planes) -> `atoms_differ`, so the planes never bind.
 *   - Unprojected fact: the view reads `fact_log_unbound` (what KIS capture records on replay), never legacy.
 *   - Clean twin: both hops carry one identical attested identity -> `same_wire`, the planes still bind.
 *
 * Defensive QA verification only: in-memory fact log, synthetic personas.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { sameRequestPlane } from '../src/server/kernel/oracles/tenancy-peer-isolation.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { roundKernelView } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { liveFactArmIdentityOf } from '../src/server/verify/replay/kis-arm-identity.ts'

/** A round whose host dispatched nothing: every exchange reads unstamped. */
const UNSTAMPED_ROUND = {
  choreography: newRoundChoreographyState(),
  hostClock: newRoundOrderClock(),
} as RoundState

const ORIGIN = 'http://127.0.0.1:4310'
const hex = (c: string): string => c.repeat(64)
const DOMAIN = hex('d')
const PEER_TOKEN = hex('2')
const ORG_A_COOKIE = hex('a')
const ORG_B_COOKIE = hex('b')

/** The peer persona on its vault credential, plus one jar `current_org` selector cookie. */
const peerWithOrg = (orgCookieHmac: string): Readonly<HostArmIdentity> =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: DOMAIN,
    principal: { kind: 'persona', handle: 'peer', tenant: 't-a', vaultAtomHmacs: [PEER_TOKEN] },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: PEER_TOKEN,
        source: { kind: 'persona_vault', persona: 'peer' },
      },
      {
        carrier: 'cookie',
        name: 'current_org',
        valueHmac: orgCookieHmac,
        source: { kind: 'jar_entry', guest: false },
      },
    ],
    negotiation: [],
  })

/** The peer's GET as the script view recorded it (the broker-added jar cookie stays off the script plane). */
function peerRead(exchangeId: string, pathAndQuery: string): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: pathAndQuery,
    pathAndQuery,
    query: {},
    rawRequestUrl: `${ORIGIN}${pathAndQuery}`,
    rawRequestHeaders: { host: '127.0.0.1:4310' },
    rawRequestBody: '',
    requestHeaders: { host: '127.0.0.1:4310' },
    requestBody: '',
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    responseJson: [],
    actorPersona: 'peer',
    actorTenant: 't-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-peer',
    usedHandles: [],
  }
}

/** A run fact log holding the baseline and probe hops with the given broker identities (absent = unprojected). */
function viewOf(
  baseline: Readonly<HostArmIdentity> | undefined,
  probe: Readonly<HostArmIdentity> | undefined,
): {
  readonly log: HostFactLog
  readonly base: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
} {
  const log = new HostFactLog({})
  const record = (exchangeId: string, armIdentity: Readonly<HostArmIdentity> | undefined) =>
    log.recordExchange({
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/docs',
      status: 200,
      actor: 'peer',
      ...(armIdentity === undefined ? {} : { armIdentity }),
    })
  record('baseline', baseline)
  record('probe', probe)
  const view = roundKernelView(
    { kind: 'recorded', factLog: log, recordedIds: new Set<string>() },
    UNSTAMPED_ROUND,
    () => {},
  )
  return {
    log,
    base: view(peerRead('baseline', '/api/docs')),
    probe: view(peerRead('probe', '/api/docs')),
  }
}

type ArmedView = TenancyCanaryExchange & { readonly armIdentity?: Readonly<HostArmIdentity> | null }

function planesBind(a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean {
  const graph = buildOracleFactGraph([a, b])
  const af: FactExchange | undefined = graph.exchangesById.get(oracleFactId(a))
  const bf: FactExchange | undefined = graph.exchangesById.get(oracleFactId(b))
  assert.ok(af && bf, 'both peer reads sealed')
  return sameRequestPlane(a, af, b, bf)
}

describe('roundKernelView carries the broker-sealed arm identity into peer isolation', () => {
  it('TP: the round view forwards each fact armIdentity verbatim (liveFactArmIdentityOf)', () => {
    const { log, base, probe } = viewOf(peerWithOrg(ORG_B_COOKIE), peerWithOrg(ORG_A_COOKIE))
    const fact = log.getExchange('baseline')
    assert.ok(fact)
    assert.deepEqual(
      (base as ArmedView).armIdentity,
      liveFactArmIdentityOf(fact),
      'the live tenancy view must carry the baseline fact armIdentity',
    )
    assert.equal((probe as ArmedView).armIdentity?.kind, 'attested')
  })

  it('TP: a current_org=B baseline and a current_org=A probe on one vault credential never bind', () => {
    const { base, probe } = viewOf(peerWithOrg(ORG_B_COOKIE), peerWithOrg(ORG_A_COOKIE))
    assert.equal(
      planesBind(base, probe),
      false,
      'atoms_differ arms must not bind as one same_principal request plane',
    )
  })

  it('unprojected facts read fact_log_unbound (replay parity), never legacy, and never bind', () => {
    const { base, probe } = viewOf(undefined, undefined)
    assert.deepEqual((base as ArmedView).armIdentity, {
      kind: 'unattested',
      reason: 'fact_log_unbound',
    })
    assert.equal(planesBind(base, probe), false)
  })

  it('clean twin: one identical attested identity on both hops still binds (same_wire)', () => {
    const { base, probe } = viewOf(peerWithOrg(ORG_A_COOKIE), peerWithOrg(ORG_A_COOKIE))
    assert.equal(planesBind(base, probe), true)
  })
})
