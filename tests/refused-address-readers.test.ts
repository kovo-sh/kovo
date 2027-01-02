/**
 * What is told of an address Kovo may not connect to. Each reader once took it, or something else for it, in a wrong way:
 * the scan's broker, the browser's proxy, the copies of an installed lab, and the money set aside for a model call.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { createLoopbackProxy, egressFetchStream } from '../src/server/boundary/egress/gateway.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import {
  InstalledLabCopies,
  LAB_COPIES_REFUSED,
} from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { neverConnected } from '../src/server/runtime/llm/provider-attempt-charge.ts'
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import { driverOn, DUST_USD, runWith } from './helpers/billing-provider.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'
import { withEnv } from './helpers/with-env.ts'
import { makePublicGrant } from './v4-tier-helpers.ts'

test('the broker names an address as not public only when the name has such an address', async () => {
  const refusal = async (origin: string, ...answers: string[]) => {
    const broker = new RequestBroker({
      resolve: async () => answers.map(address => ({ address, family: 4 as const })),
    })
    try {
      const request = {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin, method: 'GET', pathAndQuery: '/' },
      } as Parameters<RequestBroker['executeHttp']>[0]
      const audited: unknown[] = []
      const audit = (entry: unknown) => void audited.push(entry)
      const grant = makePublicGrant(origin, { audit }) as unknown as Grant
      const error = await broker.executeHttp(request, grant, AbortSignal.timeout(5_000)).then(
        () => assert.fail('no refusal'),
        (err: unknown) => err as { reasonCode: string; message: string },
      )
      assert.equal(audited.length, 1, 'audited once')
      return [error.reasonCode, error.message]
    } finally {
      await broker.closeTransport()
    }
  }
  const notPublic = 'The target hostname did not resolve exclusively to public addresses.'
  const ORIGIN = 'https://app-a.example.com'
  assert.deepEqual(await refusal(ORIGIN, '10.0.0.7'), [
    'egress_denied:private_ip_blocked',
    notPublic,
  ])
  assert.deepEqual(await refusal(ORIGIN, '127.0.0.1'), [
    'egress_denied:loopback_blocked',
    notPublic,
  ])
  assert.deepEqual(await refusal(ORIGIN), [
    'egress_denied:dns_empty',
    'Egress host "app-a.example.com" did not resolve; refusing unpinned connection.',
  ])
  using _env = withEnv({ DOCKER_HOST: 'tcp://engine.internal:443' })
  // Every name here has the one address, so the scan's host is where the Docker engine is.
  assert.deepEqual(await refusal(ORIGIN, '93.184.216.34'), [
    'egress_denied:host_denied',
    'Egress destination "app-a.example.com:443" is a Docker control endpoint (engine.internal:443); never permitted.',
  ])
})

/** Everything the proxy writes to a client that sends `head`, until the proxy ends the connection. */
async function answerTo(t: TestContext, resolveHost: () => Promise<string[]>, line: string) {
  const denied: string[] = []
  const proxy = await createLoopbackProxy({
    ...{ targetDial: CANONICAL_TARGET_DIAL, admitForward: admitAnyForward },
    ...{ labTargetOrigin: noLabTarget, allowHttp: true, killSwitch: new GlobalKillSwitch() },
    ...{ resolveHost, onDenied: ({ code }) => void denied.push(code) },
  })
  t.after(() => proxy.close())
  const socket = connect({ host: '127.0.0.1', port: proxy.port })
  t.after(() => socket.destroy())
  const auth = `Proxy-Authorization: ${proxy.authorizationHeader}`
  socket.write(`${line} HTTP/1.1\r\nHost: app-a.example.com\r\n${auth}\r\n\r\n`)
  let text = ''
  for await (const chunk of socket) text += String(chunk)
  return { text, denied }
}

for (const line of ['CONNECT app-a.example.com:443', 'GET http://app-a.example.com/']) {
  test(`${line}: a bug or a stopped run is no refusal, and still nobody is connected`, async t => {
    const log = t.mock.method(console, 'error', () => {})
    const bug = new TypeError('a bug of ours')
    const failing = await answerTo(t, () => Promise.reject(bug), line)
    assert.deepEqual(failing, { text: '', denied: [] })
    assert.deepEqual(
      log.mock.calls.map(call => call.arguments.at(-1)),
      [bug],
    )
    const ks = new GlobalKillSwitch()
    const stop = (async () => {
      ks.trip({ reason: 'stop' })
      ks.assertAllowed(null)
      return []
    }) as () => Promise<string[]>
    await assert.rejects(stop(), KillSwitchTrippedError)
    assert.deepEqual(await answerTo(t, stop, line), { text: '', denied: [] })
    assert.equal(log.mock.callCount(), 1, 'a stopped run is no bug')
  })

  test(`${line}: a refused address is answered with its own code and audited once`, async t => {
    const { text, denied } = await answerTo(t, async () => ['10.0.0.7'], line)
    assert.match(text, /^HTTP\/1\.1 403 Forbidden\r\n[^]*x-kovo-egress-denied: private_ip_blocked/i)
    assert.deepEqual(denied, ['private_ip_blocked'])
  })
}

test('a lab whose address Kovo refuses is not said to have given no answer', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'refused-address-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const copies = new InstalledLabCopies(60_000, stateDir)
  t.after(() => copies.disposeAll())
  const gate = await fakeLabCopyGate(t)
  const heard = new Set<string>()
  const hear = (message: unknown): void => void heard.add((message as { reason: string }).reason)
  subscribe(LAB_COPIES_REFUSED, hear)
  t.after(() => unsubscribe(LAB_COPIES_REFUSED, hear))
  systemDns(t, dnsError('EAI_AGAIN'))
  const at = { ...gate.at, origin: 'http://app-a.example.com:3000' }
  const out = await copies.portFor('run-a', at).fork(new AbortController().signal, {
    kind: 'fresh_state',
  })
  assert.ok(out.kind === 'unavailable')
  assert.deepEqual(
    [...heard],
    [
      'Kovo did not ask the app of the lab. ' +
        'Refused app-a.example.com: its name lookup failed (getaddrinfo EAI_AGAIN).',
    ],
  )
  assert.deepEqual(gate.asked.includes('freeze'), false)
})

test('a model call that was sent keeps its money set aside, whatever the gateway refuses after it', async t => {
  let requests = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    requests += 1
    req.resume()
    if (req.url === '/moved') return void res.writeHead(302, { location: '/other' }).end()
    res.end('x'.repeat(4_096))
  })
  const policy = { allowLocalLab: true, maxResponseBytes: 1_024 }
  const call = (path: string, init: RequestInit = {}) =>
    egressFetchStream(`${origin}${path}`, { ...init, redirect: 'error' }, policy)

  const tooLarge = await (await call('/large')).text().catch((err: unknown) => err)
  assert.equal((tooLarge as { code?: string }).code, 'response_too_large')
  assert.equal(neverConnected(tooLarge), false, 'the answer came')

  const before = requests
  const { storage, runId } = await runWith(t, 0.25)
  const moved = driverOn(storage, runId, { fetch: (_url, init) => call('/moved', init) })
  assert.equal(await moved.turn('w'), 'failed')
  assert.ok(requests > before, 'the provider got the request')
  assert.ok(storage.run(runId).reservedUsd > DUST_USD, 'it may still be charged')

  const free = await runWith(t, 0.25)
  const refused = driverOn(free.storage, free.runId, {
    fetch: (_url, init) => egressFetchStream('https://10.0.0.7/', init),
  })
  assert.equal(await refused.turn('w'), 'failed')
  assert.ok(free.storage.run(free.runId).reservedUsd < DUST_USD, 'nobody got a byte')
})
