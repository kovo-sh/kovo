/**
 * C104a W1 (<2s, $0): a vault-scrubbed `temporal_revocation` round settles through broker wire-auth custody instead of
 * a blanket refusal (`prove-temporal-revocation-custody.ts`), and every brokered retest hop tail records that custody
 * (`sendBrokerProveHop`, like the live seam's `live-egress.ts`): a server-minted session cookie reaches the fact as an
 * HMAC transition, which the kernel's `credential_custody` judge reads (a server-minted atom is never a forgery). Clean twin: a persona that re-minted its session
 * between the revocation arms rides a different credential behind the same scrubbed placeholder, so the round stops
 * as a host gap and never reaches the kernel as one binding.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { scrubbedPlaneCustodyGap } from '../src/server/verify/coding-prove/prove-temporal-revocation-custody.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

type Role = 'baseline' | 'revoke' | 'replay' | 'anon' | 'login'
const SIBLING: Role = 'login'

const atom = (
  name: string,
  value: string,
  carrier: WireCredentialAtom['carrier'] = 'cookie',
): WireCredentialAtom => ({ carrier, name, valueHmac: `hmac-${value}` as WireBindingHmac })
const custody = (atoms: readonly WireCredentialAtom[]): HostWireAuthCustody => ({
  wireCredentialAtoms: atoms,
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
})
interface Hop {
  readonly persona: string | null
  readonly atoms: readonly WireCredentialAtom[] | null
  readonly scrubbed: boolean
}
/** A round of role arms over recorded host facts (`atoms: null` = no broker custody on the fact). */
function round(hops: Readonly<Record<Role, Hop>>) {
  const facts = new Map<string, Readonly<HostExchangeFact>>()
  const arms = new Map<Role, { exchangeId: string; actorPersona: string | null }>()
  for (const [role, hop] of Object.entries(hops) as [Role, Hop][]) {
    const exchangeId = `ex-${role}`
    arms.set(role, { exchangeId, actorPersona: hop.persona })
    facts.set(exchangeId, {
      exchangeId,
      ...(hop.scrubbed ? { requestPlaneVaultScrubbed: true } : {}),
      ...(hop.atoms === null ? {} : { wireAuthCustody: custody(hop.atoms) }),
    } as unknown as HostExchangeFact)
  }
  return scrubbedPlaneCustodyGap(arms, { sibling: SIBLING, loginPair: [] }, id => facts.get(id))
}
const g0 = [atom('sid', 'g0')]
const hops = (over: Partial<Record<Role, Hop>> = {}): Record<Role, Hop> => ({
  baseline: { persona: 'user_a', atoms: g0, scrubbed: true },
  revoke: { persona: 'user_a', atoms: g0, scrubbed: true },
  replay: { persona: 'user_a', atoms: g0, scrubbed: true },
  anon: { persona: null, atoms: [], scrubbed: false },
  login: { persona: 'user_a', atoms: [atom('sid', 'g1')], scrubbed: true },
  ...over,
})

describe('temporal_revocation: vault-scrubbed planes settle through broker wire-auth custody', () => {
  test('a round with no scrubbed plane is untouched (the kernel compares the raw planes)', () => {
    const plain = (h: Hop): Hop => ({ ...h, scrubbed: false, atoms: null })
    const r = hops()
    assert.equal(
      round({
        baseline: plain(r.baseline),
        revoke: plain(r.revoke),
        replay: plain(r.replay),
        anon: plain(r.anon),
        login: plain(r.login),
      }),
      null,
    )
  })

  test('one binding atom set per persona (the sibling re-login excepted) reaches the kernel', () => {
    assert.equal(round(hops()), null)
  })

  test('a non-binding carrier (a query atom) never splits a binding the kernel does not compare', () => {
    const tagged = [...g0, atom('t', 'q-1', 'query')]
    assert.equal(
      round(hops({ revoke: { persona: 'user_a', atoms: tagged, scrubbed: true } })),
      null,
    )
  })

  test('fail closed: a scrubbed plane beside a fact with no broker custody', () => {
    const gap = round(hops({ replay: { persona: 'user_a', atoms: null, scrubbed: true } }))
    assert.equal(gap?.code, 'temporal_revocation_credential_plane_scrubbed')
    assert.match(gap.hint, /ex-replay/)
  })

  test('clean twin: the replay rode a re-minted session behind the same scrubbed placeholder', () => {
    const reminted = [atom('sid', 'g0-reminted')]
    const gap = round(hops({ replay: { persona: 'user_a', atoms: reminted, scrubbed: true } }))
    assert.equal(gap?.code, 'temporal_revocation_credential_binding_diverged')
    assert.match(gap.hint, /user_a/)
  })

  test('clean twin: an extra bearer atom on one arm is another binding, never the same grant', () => {
    const bearer = [...g0, atom('authorization', 'Bearer t-2', 'header')]
    const gap = round(hops({ revoke: { persona: 'user_a', atoms: bearer, scrubbed: true } }))
    assert.equal(gap?.code, 'temporal_revocation_credential_binding_diverged')
  })
})

describe('the brokered retest hop tail records broker wire-auth custody', () => {
  test('a real broker hop persists its wire-auth custody on the host fact (no credential value)', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const { origin } = await listenDisposable(t, (_req, res) => {
      res.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': 'sid=s-c104a-retest-7d21; Path=/; HttpOnly',
      })
      res.end('{"ok":true}')
    })
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === origin,
      audit: () => undefined,
      personas: new Map(),
    }
    const brokerRequest: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: '/api/me',
      headers: { accept: 'application/json' },
      followRedirects: false,
    }
    const broker = new RequestBroker({ rejectUnauthorized: false })
    t.after(() => broker.closeTransport())
    const response = await broker.executeHttp(brokerRequest, grant, AbortSignal.timeout(4_000))
    assert.ok(response.wireAuth, 'precondition: the broker projected wire-auth custody')
    const factLog = new HostFactLog()
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'retest:rt:c1',
      scriptRequest: {
        method: 'GET',
        url: `${origin}/api/me`,
        headers: brokerRequest.headers!,
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async () => response,
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    const recorded = factLog.getExchange('retest:rt:c1')?.wireAuthCustody
    assert.ok(recorded, 'the retest hop dropped the broker wire-auth custody')
    assert.deepEqual(
      recorded.wireCredentialAtoms,
      [],
      'an anonymous hop carries no credential atom',
    )
    assert.deepEqual(
      recorded.setCookieTransitions.map(x => `${x.kind}:${x.name}`),
      ['minted:sid'],
      'the server-minted session is attested as an HMAC',
    )
    assert.deepEqual(recorded.hostPersonaBinding, { kind: 'unbound' })
    assert.equal(
      JSON.stringify(recorded).includes('s-c104a-retest'),
      false,
      'no value leaves custody',
    )

    // Clean twin: a hop the broker did not project records no custody (never synthesized).
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'retest:rt:c2',
      scriptRequest: {
        method: 'GET',
        url: `${origin}/api/me`,
        headers: {},
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async () => ({ ...response, wireAuth: undefined }),
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    assert.equal(factLog.getExchange('retest:rt:c2')?.wireAuthCustody, undefined)
  })
})
