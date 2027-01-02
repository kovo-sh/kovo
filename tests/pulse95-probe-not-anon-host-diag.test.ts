/**
 * `missing_authentication --mode read` refuses a probe that is not anonymous and credential-free, and its hint names which
 * condition failed (the actor persona, the attested credential, or both) without printing the fingerprint. The guard
 * witness brokers refuse on the actor persona alone, before they send anything.
 *
 * The loopback rounds run the real broker, `CodingProveHost` and kernel. A live host never records a persona without a
 * credential, or a credential on the anonymous persona, so those two rounds call the settlement directly.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { RouteSettlementContext } from '../src/server/verify/coding-prove/oracle-module-contract.ts'
import { prepareMissingAuthenticationRead } from '../src/server/verify/coding-prove/prove-missing-auth-read-settlement.ts'
import {
  brokerSiblingGuard,
  brokerUnauthPrivateWitness,
  type MissingAuthWitnessPorts,
} from '../src/server/verify/coding-prove/prove-missing-auth-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA_CARRIER = /a non-anonymous actorPersona/
const CREDENTIAL_CARRIER = /a non-null credentialFingerprint/
const FINGERPRINT = 'fp-9c41d7e2ab60'

const persona = (handle: string, tenant: string): LoopbackPersona => ({
  ...{ handle, tenant, role: 'member' },
  token: `tok-${handle}-diag-71ce`,
})
/** `guest` signs in, but belongs to no named tenant. */
const PEOPLE = [persona('owner', 'org-a'), persona('peer', 'org-b'), persona('guest', 'public')]

/** One private-note read round on a route that skips its guard for signed-out callers; `prober` sends the probe. */
async function readRound(t: TestContext, prober: 'anonymous' | 'peer' | 'guest') {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const origin = await startJsonFixture(t, PEOPLE, ({ actor, method, url, json }) => {
    if (method === 'POST' && url.pathname === '/api/notes') {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const note = { id: String(101 + notes.size), owner: actor, body: String(json['body']) }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = notes.get(url.pathname.split('/')[3] ?? '')
    if (note === undefined || (actor !== null && actor !== note.owner))
      return [404, { error: 'not_found' }]
    return [200, note]
  })
  const { host } = loopbackProveHost(t, origin, PEOPLE)
  return host.runProofScript({
    oracle: 'missing_authentication',
    mode: 'read',
    targetPath: '/api/notes/101',
    script: `
      const c = kovo.mint('victimCanary')
      const r = await kovo.setup(() => kovo.user('owner').fetch('/api/notes', { method: 'POST', json: { body: c } }))
      const { id } = await r.json()
      await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json: { body: 'x' } })
      await kovo.control(() => kovo.user('peer').fetch('/api/notes/' + id))
      await kovo.probe(() => kovo.user('${prober}').fetch('/api/notes/' + id))`,
  })
}

const probeOf = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  ...{ exchangeId: 'p', seq: 1, origin: 'http://127.0.0.1:4310', method: 'GET', query: {} },
  ...{ path: '/api/notes/101', pathAndQuery: '/api/notes/101', rawRequestUrl: '/api/notes/101' },
  ...{ rawRequestHeaders: {}, rawRequestBody: undefined, requestHeaders: {} },
  ...{ requestBody: undefined, requestJson: undefined, status: 200, responseHeaders: {} },
  ...{ responseBody: '', responseJson: undefined, usedHandles: [], roleTag: 'probe' },
  ...{ actorPersona: 'anonymous', actorTenant: null, actorRole: null, credentialFingerprint: null },
  ...over,
})

/** The settlement of a round that holds only `probe`: it is refused before the host core is read. */
async function refusalOf(probe: RecordedProveExchange) {
  const ctx = {
    core: {},
    state: { exchanges: [probe] },
    input: { oracle: 'missing_authentication', mode: 'read', script: '' },
  } as unknown as RouteSettlementContext
  const out = (await prepareMissingAuthenticationRead(ctx)).commit()
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'probe_not_anonymous')
  return out
}

describe('missing_authentication --mode read names what kept the probe authenticated', () => {
  it('anonymous actor with a credential: names the credential alone, never its value', async () => {
    const out = await refusalOf(probeOf({ credentialFingerprint: FINGERPRINT }))
    assert.match(out.hint ?? '', CREDENTIAL_CARRIER)
    assert.doesNotMatch(out.hint ?? '', PERSONA_CARRIER)
    assert.ok(!JSON.stringify(out).includes(FINGERPRINT))
  })

  it('non-anonymous actor with no credential: names the persona alone', async () => {
    const out = await refusalOf(probeOf({ actorPersona: 'peer', actorTenant: 'org-b' }))
    assert.match(out.hint ?? '', PERSONA_CARRIER)
    assert.match(out.hint ?? '', /actor peer/)
    assert.doesNotMatch(out.hint ?? '', CREDENTIAL_CARRIER)
  })

  for (const [prober, persona] of [
    ['peer', true],
    ['guest', false],
  ] as const)
    it(`live round, probe sent by ${prober}: the hint reaches the script author`, async t => {
      const out = await readRound(t, prober)
      const text = JSON.stringify(out)
      assert.equal(out.confirmed, false, text)
      assert.match(text, /probe_not_anonymous/)
      assert.match(text, CREDENTIAL_CARRIER)
      assert.equal(PERSONA_CARRIER.test(text), persona, text)
      assert.ok(!text.includes(`tok-${prober}-diag-71ce`))
    })

  it('live round, credential-free anonymous probe: still confirms', async t => {
    const out = await readRound(t, 'anonymous')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

describe('the guard witness brokers refuse a non-anonymous probe before sending', () => {
  const unused = () => assert.fail('a refused probe sends nothing')
  const ports = {
    replayAs: unused,
    onCounter: unused,
    peerReplay: { personaMap: new Map(), replayAsPersona: unused },
    roleWitnesses: { kind: 'bound', sameOriginExchanges: unused },
  } as unknown as MissingAuthWitnessPorts

  it('both brokers answer probe_not_anonymous', async () => {
    const read = probeOf({ actorPersona: 'peer' })
    const write = probeOf({ actorPersona: 'peer', method: 'POST', status: 201 })
    assert.equal(await brokerUnauthPrivateWitness(ports, read, [read]), 'probe_not_anonymous')
    assert.equal(await brokerSiblingGuard(ports, write), 'probe_not_anonymous')
  })
})
