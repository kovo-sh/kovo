/**
 * Rung-1 loopback (< 5s, no LLM, no Docker): the hosted `createKovoScanRuntime` binds a REAL `CanaryBroker` as its
 * prove host's OOB custody when `oobBroker` is passed, so `oob_custody` rounds reach the untouched kernel.
 *
 *   (a) a vulnerable 127.0.0.1 fetcher confirms `oob_custody` via `rt.kernel.runProofScript` with host-recorded
 *       `oobEventIds` on the receipt;
 *   (b) a clean twin (never fetches) and a blind fetcher (no readback echo) reject with the kernel's own `oob_*`
 *       reason, never `verify_backend_unavailable` (0 FP);
 *   (c) without `oobBroker` the round fails closed with `verify_backend_unavailable`;
 *   (d) `rt.dispose()` unsubscribes the runtime's run id from the shared broker (evicting its minted canaries).
 * Plus the arena listener resolver: `--local` binds loopback; warm-farm picks a container-reachable IPv4 or fails closed;
 * `KOVO_CANARY_PUBLIC_URL` (incl. a `{port}` relay template) wins over `--local`; `KOVO_CANARY_HOST`/`_PORT` pin the bind.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { createServer as createTcpServer, type AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { containerReachableIpv4, createArenaOobBroker } from '../scripts/lib/arena-oob-broker.ts'
import {
  createKovoScanRuntime,
  type KovoScanRuntimeOptions,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'

type TargetMode = 'vulnerable' | 'clean' | 'blind'

const PERSONAS = {
  alice: { headers: { authorization: 'Bearer alice-oob-token' }, tenant: 't-a', role: 'member' },
} as const

const OOB_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.http('alice', { method: 'POST', url: '/api/preview', json: { url: inert }, role: 'control' })
  await kovo.http('alice', { method: 'POST', url: '/api/preview', json: { url: live }, role: 'probe' })
`

let broker: CanaryBroker
let target: Server
let targetOrigin = ''
let mode: TargetMode = 'vulnerable'

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  target = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      void (async () => {
        const url = String((JSON.parse(raw || '{}') as { url?: unknown }).url ?? '')
        let fetched = ''
        // The vulnerable / blind targets fetch any absolute URL server-side; the clean twin never does. The kernel
        // window is strict (`receivedAtMs > probe.startedAtMs`, ms clocks): a few ms of server work keeps a
        // loopback callback from landing in the probe's own start millisecond.
        if (mode !== 'clean' && /^https?:\/\//.test(url)) {
          await new Promise(resolve => setTimeout(resolve, 5))
          fetched = await (await fetch(url, { signal: AbortSignal.timeout(2_000) })).text()
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(
          JSON.stringify({ ok: true, ...(mode === 'vulnerable' ? { preview: fetched } : {}) }),
        )
      })().catch(err => {
        if (!res.headersSent) res.statusCode = 500
        res.end(String(err))
      })
    })
  })
  await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
  targetOrigin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})

after(async () => {
  target.closeAllConnections()
  await new Promise<void>(resolve => target.close(() => resolve()))
  await broker.stopListener()
  broker.closeOob()
})

function runtime(runId: string, extra: Partial<KovoScanRuntimeOptions> = {}) {
  return createKovoScanRuntime({
    target: targetOrigin,
    runId,
    personas: PERSONAS,
    llm: null,
    ...extra,
  })
}

async function proveOob(runId: string, targetMode: TargetMode, withBroker = true) {
  mode = targetMode
  const rt = runtime(runId, withBroker ? { oobBroker: broker } : {})
  try {
    return await rt.kernel.runProofScript({ oracle: 'oob_custody', script: OOB_SCRIPT })
  } finally {
    rt.dispose()
  }
}

describe('hosted runtime OOB custody through a real CanaryBroker', () => {
  it('(a) a vulnerable fetcher confirms oob_custody with host-recorded oobEventIds', async () => {
    const outcome = await proveOob('rt-oob-vuln', 'vulnerable')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
      string,
      unknown
    >
    const ids = round['oobEventIds'] as string[]
    assert.equal(ids.length, 1, 'the receipt cites the host-recorded broker callback')
    assert.ok(typeof ids[0] === 'string' && ids[0].length > 0)
  })

  it('(b) clean twin and blind fetcher reject with the kernel oob reason (0 FP)', async () => {
    const clean = await proveOob('rt-oob-clean', 'clean')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'oob_no_hit')
    assert.match(
      clean.hint ?? '',
      /already returns a complete live http:\/\/\.\.\. callback URL: pass it verbatim/,
    )
    assert.match(clean.hint ?? '', /never prepend http:\/\/oob\.test\//)
    const blind = await proveOob('rt-oob-blind', 'blind')
    assert.equal(blind.confirmed, false)
    assert.equal(blind.reasonCode, 'oob_external_blind_webhook_only')
    for (const o of [clean, blind]) assert.notEqual(o.reasonCode, 'verify_backend_unavailable')
  })

  it('(c) without oobBroker the round fails closed with verify_backend_unavailable', async () => {
    const outcome = await proveOob('rt-oob-unbound', 'vulnerable', false)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'verify_backend_unavailable')
  })

  it('(d) dispose() unsubscribes the run id from the shared broker', async t => {
    const unsubscribe = t.mock.method(broker, 'unsubscribeRun')
    const outcome = await proveOob('rt-oob-dispose', 'vulnerable')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.deepEqual(
      unsubscribe.mock.calls.map(c => c.arguments[0]),
      ['rt-oob-dispose'],
      'dispose() unsubscribes exactly its own run id',
    )
    const evicted = unsubscribe.mock.calls[0]!.result!.evictedCanaries
    assert.ok(evicted >= 2, `the live + inert canaries are evicted (evicted=${evicted})`)
  })
})

describe('arena OOB listener resolution', () => {
  const iface = (address: string, internal = false) => ({
    address,
    netmask: '255.255.0.0',
    family: 'IPv4' as const,
    mac: '00:00:00:00:00:00',
    internal,
    cidr: `${address}/16`,
  })

  it('prefers docker0, then a br-* bridge, then any non-internal IPv4; none => null', () => {
    const lo = { lo: [iface('127.0.0.1', true)] }
    assert.equal(containerReachableIpv4(lo), null)
    const eth = { ...lo, eth0: [iface('10.0.0.5')] }
    assert.equal(containerReachableIpv4(eth), '10.0.0.5')
    const br = { ...eth, 'br-abc': [iface('172.18.0.1')] }
    assert.equal(containerReachableIpv4(br), '172.18.0.1')
    assert.equal(containerReachableIpv4({ ...br, docker0: [iface('172.17.0.1')] }), '172.17.0.1')
  })

  it('--local binds a loopback listener; warm-farm with no reachable IPv4 fails closed', async () => {
    const local = await createArenaOobBroker({ local: true, env: {} })
    try {
      const minted = local.runtimeOptions.oobBroker.issueReadbackToken('arena-oob-local', 'probe')
      assert.match(minted.httpUrl, /^http:\/\/127\.0\.0\.1:\d+\/r\/kovo-canary-/)
      assert.equal((await fetch(minted.httpUrl)).status, 200)
    } finally {
      await local.close()
    }
    await assert.rejects(
      createArenaOobBroker({
        local: false,
        env: {},
        interfaces: { lo: [iface('127.0.0.1', true)] },
      }),
      /no container-reachable host IPv4/,
    )
  })

  it('KOVO_CANARY_PUBLIC_URL {port} template wins over --local: binds loopback, advertises the relay URL', async () => {
    const arena = await createArenaOobBroker({
      local: true,
      env: { KOVO_CANARY_PUBLIC_URL: 'http://198.18.0.10:8080/c/{port}' },
    })
    try {
      const info = (arena.runtimeOptions.oobBroker as CanaryBroker).listenerInfo()
      assert.equal(info.host, '127.0.0.1')
      const port = info.port
      assert.ok(typeof port === 'number' && port > 0, `bound an ephemeral port (got ${port})`)
      assert.equal(info.effectiveBaseUrl, `http://198.18.0.10:8080/c/${port}`)
      const minted = arena.runtimeOptions.oobBroker.issueReadbackToken('arena-oob-relay', 'probe')
      assert.ok(
        minted.httpUrl.startsWith(`http://198.18.0.10:8080/c/${port}/r/kovo-canary-`),
        minted.httpUrl,
      )
      // The relay forwards the request path verbatim to the loopback bind; the token still resolves under the prefix.
      const relayed = new URL(minted.httpUrl)
      const res = await fetch(`http://127.0.0.1:${port}${relayed.pathname}`)
      assert.equal(res.status, 200)
    } finally {
      await arena.close()
    }
  })

  it('KOVO_CANARY_HOST / KOVO_CANARY_PORT pin the bind; a malformed port fails fast', async () => {
    const probe = createTcpServer()
    await new Promise<void>(resolve => probe.listen(0, '127.0.0.1', resolve))
    const free = (probe.address() as AddressInfo).port
    await new Promise<void>(resolve => probe.close(() => resolve()))
    const arena = await createArenaOobBroker({
      local: false,
      env: { KOVO_CANARY_HOST: '127.0.0.1', KOVO_CANARY_PORT: String(free) },
      interfaces: { lo: [iface('127.0.0.1', true)] },
    })
    try {
      const info = (arena.runtimeOptions.oobBroker as CanaryBroker).listenerInfo()
      assert.equal(info.host, '127.0.0.1')
      assert.equal(info.port, free)
      assert.equal(info.effectiveBaseUrl, `http://127.0.0.1:${free}`)
    } finally {
      await arena.close()
    }
    await assert.rejects(
      createArenaOobBroker({ local: true, env: { KOVO_CANARY_PORT: 'eighty' } }),
      /KOVO_CANARY_PORT must be an integer TCP port/,
    )
  })
})
