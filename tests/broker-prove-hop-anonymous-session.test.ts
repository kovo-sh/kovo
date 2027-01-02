/**
 * An anonymous prove hop may ride its own broker cookie jar (`kovo.jar()`). The jar handle keeps its cookies apart; it
 * is not an identity, so the retest recorder (`sendBrokerProveHop`) must not write it on the fact as `sessionId`, or the
 * kernel refuses a genuinely anonymous probe as `probe_not_anonymous`. The live seam never writes it.
 *
 * Real broker -> real 127.0.0.1 target -> production recorder -> the kernel's own credential-free reading (<1s, $0).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isCredentiallessEntry } from '../src/server/kernel/invariants/credential-provenance.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const JAR_A = roundSessionBrokerHandle('r1:1')
const JAR_B = roundSessionBrokerHandle('r1:2')

/** `/visit` sets a cookie; every request's `Cookie` header is kept as the target received it. */
async function proveHops(t: TestContext) {
  const cookiesSeen: (string | null)[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    cookiesSeen.push(req.headers.cookie ?? null)
    res.writeHead(200, {
      'content-type': 'application/json',
      ...(req.url === '/visit' ? { 'set-cookie': 'visitor=v-4821; Path=/' } : {}),
    })
    res.end('{"ok":true}')
  })
  const alice = {
    id: 'persona-alice',
    handle: 'alice',
    roleLabel: 'member:t1',
    tenantRef: 't1',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Fixture-Session',
    secret: 'alice-fixture-token',
    canaryMarkers: [],
    session: { headerType: 'header', value: 'alice-fixture-token', adapterUsed: 'static' },
  } as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['alice', alice]]),
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const forwarded: (string | undefined)[] = []
  let seq = 0
  const send = async (path: string, session: string, persona?: string) => {
    const exchangeId = `hop-${++seq}`
    const brokerRequest: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: path,
      headers: {},
      session,
      ...(persona ? { persona } : {}),
    }
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => exchangeId,
      scriptRequest: {
        method: 'GET',
        url: `${origin}${path}`,
        headers: {},
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: armed => {
        forwarded.push(armed.session)
        return broker.executeHttp(armed, grant, AbortSignal.timeout(4_000))
      },
      grant,
      actorTenant: persona ? 't1' : null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    const fact = factLog.getExchange(exchangeId)
    const entry = factLog.toHostSignedTranscript().entries?.find(e => e.exchangeId === exchangeId)
    assert.ok(fact && entry)
    return { fact, entry }
  }
  return { send, forwarded, cookiesSeen }
}

describe('sendBrokerProveHop: a broker jar is not an actor identity', () => {
  test('an anonymous hop forwards its jar to the broker and stays credential-free', async t => {
    const { send, forwarded } = await proveHops(t)
    const { fact, entry } = await send('/read', JAR_A)
    assert.deepEqual(forwarded, [JAR_A])
    assert.equal(fact.actor, null)
    assert.equal(fact.sessionId ?? null, null)
    assert.equal(isCredentiallessEntry(entry), true)
  })

  test('a persona hop still records its session and is never credential-free', async t => {
    const { send, forwarded } = await proveHops(t)
    const { fact, entry } = await send('/read', JAR_A, 'alice')
    assert.deepEqual(forwarded, [JAR_A])
    assert.equal(fact.actor, 'alice')
    assert.equal(fact.sessionId, JAR_A)
    assert.equal(isCredentiallessEntry(entry), false)
  })

  test('0 FP: an anonymous jar that replays a cookie is not credential-free; a second jar never sees it', async t => {
    const { send, cookiesSeen } = await proveHops(t)
    await send('/visit', JAR_A)
    const replayed = await send('/read', JAR_A)
    const other = await send('/read', JAR_B)
    assert.deepEqual(cookiesSeen, [null, 'visitor=v-4821', null])
    assert.equal(replayed.fact.sessionId ?? null, null)
    assert.equal(isCredentiallessEntry(replayed.entry), false)
    assert.equal(isCredentiallessEntry(other.entry), true)
  })
})
