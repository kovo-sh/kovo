// @kernel @fixes pmr-cb14f72fc53c pmr-e085e56d03ee kernel-r305-c60-be83cb1ef4-p-bebabd71fa70-p0-ad28b0c61a
/**
 * Whose exchange `provenancePrincipal` calls a signed-out read: public only when it is `GET /` or its exact target was
 * linked by an earlier public read and, for a guest jar, every earlier signed-out hop was public too.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { provenancePrincipal } from '../src/server/kernel/causal/adapters/disclosure-grant-provenance.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const CODE = 'inv-77c1e2'
const JAR = 'visitor-jar'
type Who = 'actor' | 'owner' | 'guest' | 'nobody'
interface Hop {
  readonly id: string
  readonly who: Who
  readonly path: string
  readonly got?: unknown
  /** Set: the hop answers 302 to this target instead of serving `got`. */
  readonly redirectsTo?: string
}

const custodyOf = (who: Who): WireAuthCustodyPlane => {
  const value = (who === 'guest' ? JAR : who) as WireBindingHmac
  const signedIn = who === 'actor' || who === 'owner'
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms:
        who === 'nobody' ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: value }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: signedIn
        ? { kind: 'persona', personaHandle: who, atomHmacs: [value] }
        : { kind: 'unbound' },
      guestAtomHmacs: who === 'guest' ? [value] : [],
    },
  }
}

/** The principal of hop `id` in a run of `hops`, then one owner read and one actor read. */
function principalOf(id: string, hops: readonly Hop[]): string {
  const run: readonly Hop[] = [
    ...hops,
    { id: 'owner', who: 'owner', path: '/api/workspace' },
    { id: 'actor', who: 'actor', path: '/api/workspace' },
  ]
  const sealed = sealLedger(
    run.map((h, i): RawFactExchangeInput => ({
      exchangeId: h.id,
      seq: i + 1,
      origin: 'https://app.example.test',
      method: 'GET',
      pathAndQuery: h.path,
      requestHeaders: { accept: 'application/json' },
      ...(h.redirectsTo === undefined
        ? {
            status: 200,
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: JSON.stringify(h.got ?? { ok: true }),
          }
        : { status: 302, responseHeaders: { location: h.redirectsTo }, responseBody: '' }),
      wireAuthCustody: custodyOf(h.who),
    })),
  )
  assert.ok(sealed)
  const [arm, probe, owner] = [id, 'actor', 'owner'].map(x => sealed.arms.get(x))
  assert.ok(arm && probe && owner)
  return provenancePrincipal(sealed.p, probe, owner)(arm)
}

const plain = (who: Who): Hop => ({ id: 'read', who, path: '/' })
const linked = (who: Who): Hop => ({ id: 'read', who, path: `/api/shared/${CODE}` })
const shows = (who: Who, path = '/'): Hop => ({
  id: 'issuer',
  who,
  path,
  got: { next: `/api/shared/${CODE}` },
})

test('FP: a read behind a link that no public read issued is not public', () => {
  for (const who of ['guest', 'nobody'] as const) {
    assert.notEqual(principalOf('read', [linked(who)]), 'public')
    for (const issuer of [shows('owner'), shows('actor'), shows('nobody', '/join/tok-5b1d90')])
      assert.notEqual(principalOf('read', [issuer, linked(who)]), 'public')
  }
})

test('FP: a guest read after a 200 GET of a link is not public', () => {
  for (const who of ['guest', 'nobody'] as const) {
    const join: Hop = { id: 'join', who, path: `/join?code=${CODE}` }
    assert.notEqual(principalOf('read', [join, plain('guest')]), 'public')
  }
})

test('TP twin: a plain read, or one whose target a public page linked, is public', () => {
  for (const who of ['guest', 'nobody'] as const) {
    assert.equal(principalOf('read', [plain(who)]), 'public')
    assert.equal(principalOf('read', [shows('nobody'), linked(who)]), 'public')
  }
  const later: Hop = { id: 'join', who: 'guest', path: `/join?code=${CODE}` }
  assert.equal(principalOf('read', [plain('guest'), later]), 'public')
})

const bounce: Hop = { id: 'bounce', who: 'nobody', path: '/', redirectsTo: `/api/shared/${CODE}` }

test('FP: a read of a link a redirect minted for one visitor is not public, nor is a later read in its jar', () => {
  for (const who of ['guest', 'nobody'] as const)
    assert.notEqual(principalOf('read', [bounce, linked(who)]), 'public')
  assert.notEqual(principalOf('read', [bounce, plain('guest')]), 'public')
})

test('TP twin: beside that redirect, a home page or a page it links is public to a read with no credential', () => {
  assert.equal(principalOf('read', [bounce, plain('nobody')]), 'public')
  assert.equal(principalOf('read', [bounce, shows('nobody'), linked('nobody')]), 'public')
  assert.equal(principalOf('read', [plain('guest'), bounce]), 'public')
})
