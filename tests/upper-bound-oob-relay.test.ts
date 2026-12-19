/**
 * Upper-Bound farm OOB relay contract (hermetic, 127.0.0.1 + a tmp AF_UNIX socket only).
 *
 * Egress-guarded farm apps (an app-level SSRF egress allowlist) reach the host canary only through the seeded
 * `ssrf-oob` relay container -> host AF_UNIX socket. The runner must resolve that relay from `farm.json`, have the
 * case's own canary broker serve that socket (attested relay source class, accepted by the durable OOB ingest gate) and
 * advertise the relay URL through per-case listener options (never `process.env`, so concurrent cases stay
 * independent); an operator-pinned canary setting always disables the relay.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  canaryHostListener,
  type CaseCanaryLease,
  FARM_OOB_RELAY_SOCKET,
  leaseCaseCanary,
  operatorPinnedCanary,
  resolveFarmOobRelay,
} from '../scripts/lib/upper-bound-oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import { AF_UNIX_RELAY_SOURCE } from '../src/server/storage/oob-relay-ip.ts'

const farmWithRelay = (service: string, url: string) => ({
  personaSeed: { ssrf_canary: { oob_relay: { service, ip: '198.18.0.10', url } } },
})

function stateDirWith(service?: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'ub-oob-'))
  if (service) mkdirSync(join(dir, 'target', service), { recursive: true })
  return dir
}

test('resolveFarmOobRelay: farm.json relay + present socket dir -> socket path and relay origin', t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.deepEqual(
    resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080/')),
    {
      socketPath: join(dir, 'target', 'ssrf-oob', FARM_OOB_RELAY_SOCKET),
      publicUrl: 'http://198.18.0.10:8080',
    },
  )
})

test('resolveFarmOobRelay: no relay, missing dir, traversal, or non-http(s) URL -> null', t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(resolveFarmOobRelay(dir, { personaSeed: {} }), null)
  assert.equal(resolveFarmOobRelay(dir, null), null)
  assert.equal(
    resolveFarmOobRelay(null, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080')),
    null,
  )
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('other', 'http://198.18.0.10:8080')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('../x', 'http://198.18.0.10:8080')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'ftp://198.18.0.10')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'not a url')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'file:///run/oob')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'javascript://x/%0a1')), null)
})

test('resolveFarmOobRelay: an https relay (TLS sidecar on :8443, ephemeral CA) advertises its https origin', t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.deepEqual(
    resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'https://oob-relay.internal:8443/cb')),
    {
      socketPath: join(dir, 'target', 'ssrf-oob', FARM_OOB_RELAY_SOCKET),
      publicUrl: 'https://oob-relay.internal:8443',
    },
  )
})

test('operatorPinnedCanary: any pinned canary key disables the relay', () => {
  assert.equal(operatorPinnedCanary({}), false)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_HOST: '  ' }), false)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_PORT: '9999' }), true)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_PUBLIC_URL: 'http://198.18.0.10:8080' }), true)
})

const CANARY_KEYS = ['KOVO_CANARY_HOST', 'KOVO_CANARY_PORT', 'KOVO_CANARY_PUBLIC_URL'] as const
const canaryEnv = () => CANARY_KEYS.map(k => process.env[k])

/** GET `path` over the AF_UNIX relay socket; resolves the response body. */
const viaSocket = (socketPath: string, path: string) =>
  new Promise<string>((res, rej) => {
    const req = request({ socketPath, path, agent: false }, r => {
      let out = ''
      r.on('data', c => (out += String(c)))
      r.on('end', () => res(out))
    })
    req.on('error', rej)
    req.end()
  })

/** The case's run broker bound from its lease listener (as `runSynthExecution({ canaryListener })` does). */
async function caseBroker(
  lease: CaseCanaryLease,
): Promise<{ broker: CanaryBroker; close(): Promise<void> }> {
  const broker = new CanaryBroker()
  await broker.startListener({ ...lease.listener! })
  return {
    broker,
    close: async () => {
      await broker.stop()
      broker.closeOob()
    },
  }
}

/** Deliver one relay callback for a freshly minted canary; the broker hit and the durable relay row it produced. */
async function relayCallback(broker: CanaryBroker, socketPath: string, runId: string) {
  const { token } = broker.mintCanary(runId, 'relay-ssrf')
  await viaSocket(socketPath, `/c/${token}`)
  return {
    hits: broker.checkCanary(token, { runId }).hits,
    durable: broker.oob.callbacksForToken(token),
  }
}

function assertAttested(out: Awaited<ReturnType<typeof relayCallback>>, label: string): void {
  assert.deepEqual(
    out.hits.map(h => h.remoteIp),
    [AF_UNIX_RELAY_SOURCE],
    `${label}: attested broker hit`,
  )
  assert.deepEqual(
    out.durable.map(c => c.sourceIp),
    [AF_UNIX_RELAY_SOURCE],
    `${label}: the durable ingest gate accepted the relay callback`,
  )
}

test('canaryHostListener: docker-host resolutions become per-case listener options; explicit/loopback stay env', () => {
  assert.equal(
    canaryHostListener({ bindHost: '127.0.0.1', advertiseHost: '127.0.0.1', source: 'loopback' }),
    null,
  )
  assert.equal(
    canaryHostListener({ bindHost: '10.1.1.1', advertiseHost: '10.1.1.1', source: 'explicit' }),
    null,
  )
  assert.deepEqual(
    canaryHostListener({ bindHost: '172.17.0.1', advertiseHost: '172.17.0.1', source: 'docker0' }),
    { host: '172.17.0.1' },
  )
  assert.deepEqual(
    canaryHostListener({
      bindHost: '0.0.0.0',
      advertiseHost: 'host.docker.internal',
      source: 'docker-desktop',
    }),
    { host: '0.0.0.0', advertiseHost: 'host.docker.internal' },
  )
})

test('leaseCaseCanary: the case broker serves the farm AF_UNIX relay socket as attested ingest, zero env mutation', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const before = canaryEnv()

  const fallback = { host: '127.0.0.1', advertiseHost: 'host.docker.internal' }
  const inert = await leaseCaseCanary(undefined, fallback)
  assert.equal(inert.relayed, false)
  assert.deepEqual(inert.listener, fallback, 'no relay: the docker-host fallback rides the case')
  await inert.release()

  const lease = await leaseCaseCanary(relay, fallback)
  try {
    assert.equal(lease.relayed, true)
    assert.deepEqual(canaryEnv(), before, 'process.env is never leased')
    // The relayed TCP bind is the docker-host fallback, so the broker's co-bound internal sentinel is reachable.
    assert.equal(lease.listener?.host, '127.0.0.1')
    assert.equal(lease.listener?.advertiseHost, 'host.docker.internal')
    assert.equal(lease.listener?.publicBaseUrl, 'http://198.18.0.10:8080')
    assert.equal(lease.listener?.relaySocketPath, relay.socketPath)
    const run = await caseBroker(lease)
    try {
      assert.ok(
        statSync(relay.socketPath).isSocket(),
        'broker bound the relay socket in the relay dir',
      )
      assert.equal(
        statSync(relay.socketPath).mode & 0o777,
        0o666,
        'relay container user can connect',
      )
      assertAttested(await relayCallback(run.broker, relay.socketPath, 'run-relay-1'), 'relay')
    } finally {
      await run.close()
    }
  } finally {
    await lease.release()
  }
  assert.deepEqual(canaryEnv(), before, 'canary env untouched')
  assert.equal(existsSync(relay.socketPath), false, 'relay socket removed')
})

test('two concurrent relay leases keep independent brokers and callback routing', async t => {
  const [dirA, dirB] = [stateDirWith('ssrf-oob'), stateDirWith('ssrf-oob')]
  t.after(() => [dirA, dirB].forEach(d => rmSync(d, { recursive: true, force: true })))
  const relayA = resolveFarmOobRelay(dirA, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const relayB = resolveFarmOobRelay(dirB, farmWithRelay('ssrf-oob', 'http://198.18.0.20:9090'))!
  const before = canaryEnv()
  const [a, b] = await Promise.all([leaseCaseCanary(relayA, null), leaseCaseCanary(relayB, null)])
  const [runA, runB] = await Promise.all([caseBroker(a), caseBroker(b)])
  try {
    assert.equal(a.listener?.publicBaseUrl, 'http://198.18.0.10:8080')
    assert.equal(b.listener?.publicBaseUrl, 'http://198.18.0.20:9090')
    assert.deepEqual(canaryEnv(), before, 'no process-global canary state')
    const tokenA = runA.broker.mintCanary('run-relay-a', 'relay-ssrf').token
    const tokenB = runB.broker.mintCanary('run-relay-b', 'relay-ssrf').token
    await Promise.all([
      viaSocket(relayA.socketPath, `/c/${tokenA}`),
      viaSocket(relayB.socketPath, `/c/${tokenB}`),
    ])
    assert.equal(
      runA.broker.checkCanary(tokenA).hits.length,
      1,
      'case A callback reaches case A broker',
    )
    assert.equal(
      runB.broker.checkCanary(tokenB).hits.length,
      1,
      'case B callback reaches case B broker',
    )
    assert.equal(runB.broker.checkCanary(tokenA).hits.length, 0, 'never case B broker')
    await runA.close()
    await a.release()
    assert.equal(existsSync(relayA.socketPath), false)
    assert.ok(statSync(relayB.socketPath).isSocket(), "releasing A never tears down B's listener")
  } finally {
    await runB.close()
    await b.release()
  }
})

test('leases on ONE relay socket path serialize: B binds only after A releases, and A never unlinks B', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const a = await leaseCaseCanary(relay, null)
  const runA = await caseBroker(a)
  // Inode numbers alone are not an identity: ext4/tmpfs hand A's freed inode straight to B's bind. Pair it with the
  // nanosecond ctime (B binds >= 50ms after A) so "same socket" means the same filesystem object.
  const socketId = (p: string) => {
    const st = statSync(p, { bigint: true })
    return `${st.ino}:${st.ctimeNs}`
  }
  const idA = socketId(relay.socketPath)
  let bReady = false
  const pendingB = leaseCaseCanary(relay, null).then(lease => ((bReady = true), lease))
  await new Promise(res => setTimeout(res, 50))
  assert.equal(bReady, false, 'second lease on the same path waits for the first release')
  assert.equal(socketId(relay.socketPath), idA, "A's relay socket is not clobbered")
  await runA.close()
  await a.release()
  const b = await pendingB
  const runB = await caseBroker(b)
  try {
    assert.ok(statSync(relay.socketPath).isSocket())
    assert.notEqual(socketId(relay.socketPath), idA, 'B bound its own socket')
    await a.release()
    assert.ok(
      statSync(relay.socketPath).isSocket(),
      "a repeated A release never unlinks B's socket",
    )
    assertAttested(await relayCallback(runB.broker, relay.socketPath, 'run-relay-b'), 'B')
  } finally {
    await runB.close()
    await b.release()
  }
  assert.equal(existsSync(relay.socketPath), false, 'last holder removes the socket')
  const c = await leaseCaseCanary(relay, null)
  await c.release()
})

test('a live listener owned by another process is never stolen; a failed lease frees the path', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  // Stand-in for a foreign live listener (e.g. a concurrent farm scan) on the same socket path.
  const foreign = createServer(s => s.end())
  await new Promise<void>(res => foreign.listen(relay.socketPath, () => res()))
  const inoForeign = statSync(relay.socketPath).ino
  try {
    await assert.rejects(leaseCaseCanary(relay, null), /held by another live listener/)
    assert.equal(statSync(relay.socketPath).ino, inoForeign, 'foreign socket left intact')
  } finally {
    await new Promise<void>(res => foreign.close(() => res()))
  }
  // A dead leftover (a crashed run's socket path) is cleared; the rejected lease released its in-process slot.
  writeFileSync(relay.socketPath, 'stale')
  const lease = await leaseCaseCanary(relay, null)
  assert.equal(existsSync(relay.socketPath), false, 'stale leftover cleared for the broker bind')
  await lease.release()
})

test('relayed lease: the run broker co-binds its internal sentinel beside the relay, never attesting disjoint', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const lease = await leaseCaseCanary(relay, null)
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
    await lease.release()
  })
  assert.equal(lease.listener?.host, '127.0.0.1')
  const info = await broker.startListener({ ...lease.listener! })
  assert.equal(info.imdsRunning, true)
  assert.deepEqual(info.internalSentinel, {
    kind: 'bound',
    address: '127.0.0.1',
    addressClass: 'loopback',
    tls: true,
    source: 'relay_internal_socket',
  })
  // The 198.18 relay base is co-hosted: never attested public, so a blind internal hit cannot confirm (redirect/imds only).
  assert.deepEqual(broker.addressClass(), { externalIsPrivate: null, internalIsPrivate: true })
  const target = broker.getImdsMetadataTarget('run-relayed')
  assert.ok(
    target,
    'the relayed run mints a Tier-B metadata target (was null behind the 198.18 public base)',
  )
  const creds = '/latest/meta-data/iam/security-credentials/kovo-lab-role'
  const hit = await fetch(`${target.metadataBaseUrl}${creds}`, {
    signal: AbortSignal.timeout(3_000),
  })
  assert.equal(hit.status, 200)
  await hit.text()
  const imdsHits = () =>
    broker.checkCanary(target.token).hits.filter(h => h.receiptKind === 'imds_hit').length
  assert.equal(imdsHits(), 1, 'a real metadata fetch is a broker-attested imds_hit')
  // The public callback listener never serves metadata: no hit is ever attributed through it.
  const external = await fetch(`${info.localBaseUrl}/i/${target.token}${creds}`, {
    signal: AbortSignal.timeout(3_000),
  })
  assert.equal(external.status, 404)
  await external.text()
  assert.equal(imdsHits(), 1)
})
