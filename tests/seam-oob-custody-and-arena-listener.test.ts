/**
 * Rung-1 loopback (< 5s, no LLM, no Docker): the production in-process seam binds its REAL `CanaryBroker`
 * (`services.canaryBroker`) as the prove host's OOB custody, so `oob_custody` rounds reach the causal kernel.
 *
 *   (a) a vulnerable 127.0.0.1 fetcher confirms `oob_custody` via `rt.kernel.runProofScript` with host-recorded
 *       `oobEventIds` on the receipt;
 *   (b) a clean twin (never fetches) and a blind fetcher (no readback echo; the pinned P2-2B-5 Tier-B recall gap)
 *       reject with the kernel's own `oob_*` reason, never `verify_backend_unavailable` (0 FP);
 *   The vulnerable, blind and dispose rounds run under the production drain window (`PROVE_OOB_DRAIN_MS`, pinned to the
 *   registered host OOB custody grace). Only the silent clean twin, whose target never fetches anything, drains a
 *   test-narrowed window: no callback can ever arrive, so the other ~14s of drain was idle wall time;
 *   (c) disposing the cell unsubscribes its run id from the shared broker (evicting its minted canaries).
 * Plus the arena listener resolver: `KOVO_CANARY_HOST=127.0.0.1` binds loopback; else a container-reachable IPv4 or fail closed;
 * `KOVO_CANARY_PUBLIC_URL` (incl. a `{port}` relay template) wins over `--local`; `KOVO_CANARY_HOST`/`_PORT` pin the bind.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { createServer as createTcpServer, type AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { containerReachableIpv4, createArenaOobBroker } from '../scripts/lib/arena-oob-broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../src/server/run-safety-budgets.ts'
import '../src/server/storage/oob-relay.ts'
import {
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type TargetMode = 'vulnerable' | 'clean' | 'blind'

const PERSONAS = {
  alice: {
    headers: { authorization: 'Bearer alice-oob-token' },
    tenant: 't-a',
    role: 'member',
    privilege: 'member',
  },
} as const

const OOB_SCRIPT = `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.control(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: inert } }))
  await kovo.probe(() => kovo.user('alice').fetch('/api/preview', { method: 'POST', json: { url: live } }))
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

/** Drain window for the silent clean twin only (its target never fetches, so nothing can call back). */
const SILENT_TWIN_DRAIN_MS = 1_000

async function proveOob(targetMode: TargetMode, onRunId: (runId: string) => void = () => {}) {
  mode = targetMode
  // Every non-clean round settles under the unnarrowed production window.
  assert.equal(
    PROVE_OOB_DRAIN_WINDOW.ms,
    targetMode === 'clean' ? SILENT_TWIN_DRAIN_MS : PROVE_OOB_DRAIN_MS,
  )
  const rt = await createSeamScanRuntime({
    target: targetOrigin,
    personas: PERSONAS,
    canaryBroker: broker,
  })
  onRunId(rt.runId)
  try {
    return await rt.kernel.runProofScript({ oracle: 'oob_custody', script: OOB_SCRIPT })
  } finally {
    await rt.dispose()
  }
}

describe('in-process seam OOB custody through a real CanaryBroker', () => {
  it('(a) a vulnerable fetcher confirms oob_custody with host-recorded oobEventIds', async () => {
    const outcome = await proveOob('vulnerable')
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as Record<
      string,
      unknown
    >
    const ids = round['oobEventIds'] as string[]
    assert.equal(ids.length, 1, 'the receipt cites the host-recorded broker callback')
    assert.ok(typeof ids[0] === 'string' && ids[0].length > 0)
  })

  it('(b) a clean twin rejects with the kernel oob reason (0 FP); a blind fetcher confirms its probe-exclusive Tier-B sentinel', async () => {
    assert.equal(
      PROVE_OOB_DRAIN_MS,
      OOB_CUSTODY_GRACE_DEFAULT_MS,
      'production drain = host OOB custody grace',
    )
    const clean = await (async () => {
      using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(SILENT_TWIN_DRAIN_MS)
      return await proveOob('clean')
    })()
    assert.equal(PROVE_OOB_DRAIN_WINDOW.ms, PROVE_OOB_DRAIN_MS, 'the narrowed window is restored')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'oob_no_connection_hit')
    assert.match(
      clean.hint ?? '',
      /already returns a complete live http:\/\/\.\.\. callback URL: pass it verbatim/,
    )
    assert.match(clean.hint ?? '', /never prepend http:\/\/oob\.test\//)
    assert.notEqual(clean.reasonCode, 'verify_backend_unavailable')
    // The blind fetcher's plain live callback is no boundary, but its direct-trigger Tier-B sentinel is
    // probe-exclusive: the causal tier now settles the control-first watch and confirms it (P2-2B-5 recall gap closed).
    const blind = await proveOob('blind')
    assert.equal(blind.confirmed, true, `${blind.reasonCode}: ${blind.hint ?? ''}`)
  })

  it('(c) dispose() unsubscribes the cell run id from the shared broker', async t => {
    const unsubscribe = t.mock.method(broker, 'unsubscribeRun')
    let runId = ''
    const outcome = await proveOob('vulnerable', id => (runId = id))
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint ?? ''}`)
    assert.deepEqual(
      unsubscribe.mock.calls.map(c => c.arguments[0]),
      [runId],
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

  it('KOVO_CANARY_HOST=127.0.0.1 binds a loopback listener; no reachable IPv4 fails closed', async () => {
    const local = await createArenaOobBroker({
      local: true,
      env: { KOVO_CANARY_HOST: '127.0.0.1' },
    })
    try {
      const minted = local.canaryBroker.issueReadbackToken('arena-oob-local', 'probe')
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
      const info = arena.canaryBroker.listenerInfo()
      assert.equal(info.host, '127.0.0.1')
      const port = info.port
      assert.ok(typeof port === 'number' && port > 0, `bound an ephemeral port (got ${port})`)
      assert.equal(info.effectiveBaseUrl, `http://198.18.0.10:8080/c/${port}`)
      const minted = arena.canaryBroker.issueReadbackToken('arena-oob-relay', 'probe')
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

  it('takes {port} in the host part too, which is a URL only once the port is bound', async t => {
    const url = 'http://198.18.0.10:{port}/c'
    const before = process.env.KOVO_CANARY_PUBLIC_URL
    process.env.KOVO_CANARY_PUBLIC_URL = url
    t.after(() => {
      if (before === undefined) delete process.env.KOVO_CANARY_PUBLIC_URL
      else process.env.KOVO_CANARY_PUBLIC_URL = before
    })
    const arena = await createArenaOobBroker({ local: true })
    try {
      const { port, effectiveBaseUrl } = arena.canaryBroker.listenerInfo()
      assert.equal(effectiveBaseUrl, `http://198.18.0.10:${port}/c`)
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
      const info = arena.canaryBroker.listenerInfo()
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
