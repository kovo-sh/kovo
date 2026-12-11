/**
 * Upper-Bound farm OOB relay contract (hermetic, 127.0.0.1 + a tmp AF_UNIX socket only).
 *
 * Egress-guarded farm apps (Label Studio `SSRF_PROTECTION_ENABLED`) reach the host canary only through the seeded
 * `ssrf-oob` relay container -> host AF_UNIX socket. The runner must resolve that relay from `farm.json`, bridge the
 * socket to the case's `127.0.0.1` canary port and advertise the relay URL through per-case listener options (never
 * `process.env`, so concurrent cases stay independent); an operator-pinned canary setting always disables the relay.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { request } from 'node:http'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  canaryHostListener,
  FARM_OOB_RELAY_SOCKET,
  leaseCaseCanary,
  operatorPinnedCanary,
  relayImdsListener,
  resolveFarmOobRelay,
} from '../scripts/lib/upper-bound-oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import { listenDisposable } from './helpers/disposable.ts'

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

test('resolveFarmOobRelay: no relay, missing dir, traversal, or non-http URL -> null', t => {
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

test('leaseCaseCanary: bridges the AF_UNIX socket to the case 127.0.0.1 canary port with zero env mutation', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const before = canaryEnv()

  const fallback = { host: '172.17.0.1' }
  const inert = await leaseCaseCanary(undefined, fallback)
  assert.equal(inert.relayed, false)
  assert.deepEqual(inert.listener, fallback, 'no relay: the docker-host fallback rides the case')
  await inert.release()

  const lease = await leaseCaseCanary(relay, fallback)
  try {
    assert.equal(lease.relayed, true)
    assert.deepEqual(canaryEnv(), before, 'process.env is never leased')
    assert.equal(lease.listener?.host, '127.0.0.1')
    assert.equal(lease.listener?.publicBaseUrl, 'http://198.18.0.10:8080')
    assert.ok(statSync(relay.socketPath).isSocket(), 'bridge socket bound in the relay dir')
    assert.equal(statSync(relay.socketPath).mode & 0o777, 0o666, 'relay container user can connect')
    // Stand-in canary listener on the case port; a request over the socket must reach it.
    await listenDisposable(t, (req, res) => res.end(`seen ${req.url}`), {
      host: '127.0.0.1',
      port: lease.listener?.port,
    })
    assert.equal(await viaSocket(relay.socketPath, '/cb/token-1'), 'seen /cb/token-1')
  } finally {
    await lease.release()
  }
  assert.deepEqual(canaryEnv(), before, 'canary env untouched')
  assert.equal(existsSync(relay.socketPath), false, 'bridge socket removed')
})

test('two concurrent relay leases keep independent listener endpoints and callback routing', async t => {
  const [dirA, dirB] = [stateDirWith('ssrf-oob'), stateDirWith('ssrf-oob')]
  t.after(() => [dirA, dirB].forEach(d => rmSync(d, { recursive: true, force: true })))
  const relayA = resolveFarmOobRelay(dirA, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const relayB = resolveFarmOobRelay(dirB, farmWithRelay('ssrf-oob', 'http://198.18.0.20:9090'))!
  const before = canaryEnv()
  const [a, b] = await Promise.all([leaseCaseCanary(relayA, null), leaseCaseCanary(relayB, null)])
  try {
    assert.equal(a.listener?.publicBaseUrl, 'http://198.18.0.10:8080')
    assert.equal(b.listener?.publicBaseUrl, 'http://198.18.0.20:9090')
    assert.notEqual(a.listener?.port, b.listener?.port, 'distinct per-case canary ports')
    assert.deepEqual(canaryEnv(), before, 'no process-global canary state')
    const listen = (label: string, port: number | undefined) =>
      listenDisposable(t, (req, res) => res.end(`${label} ${req.url}`), { host: '127.0.0.1', port })
    await listen('A', a.listener?.port)
    await listen('B', b.listener?.port)
    const [hitA, hitB] = await Promise.all([
      viaSocket(relayA.socketPath, '/cb/token-a'),
      viaSocket(relayB.socketPath, '/cb/token-b'),
    ])
    assert.equal(hitA, 'A /cb/token-a', 'case A callback reaches only case A listener')
    assert.equal(hitB, 'B /cb/token-b', 'case B callback reaches only case B listener')
    await a.release()
    assert.equal(existsSync(relayA.socketPath), false)
    assert.ok(statSync(relayB.socketPath).isSocket(), "releasing A never tears down B's bridge")
  } finally {
    await b.release()
  }
})

test('leases on ONE relay socket path serialize: B binds only after A releases, and A never unlinks B', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const a = await leaseCaseCanary(relay, null)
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
  assert.equal(socketId(relay.socketPath), idA, "A's bridge socket is not clobbered")
  await a.release()
  const b = await pendingB
  try {
    assert.ok(statSync(relay.socketPath).isSocket())
    assert.notEqual(socketId(relay.socketPath), idA, 'B bound its own socket')
    await a.release()
    assert.ok(
      statSync(relay.socketPath).isSocket(),
      "a repeated A release never unlinks B's socket",
    )
    await listenDisposable(t, (req, res) => res.end(`B ${req.url}`), {
      host: '127.0.0.1',
      port: b.listener?.port,
    })
    assert.equal(await viaSocket(relay.socketPath, '/cb/token-b'), 'B /cb/token-b')
  } finally {
    await b.release()
  }
  assert.equal(existsSync(relay.socketPath), false, 'last holder removes the socket')
  const c = await leaseCaseCanary(relay, null)
  await c.release()
})

test('a live bridge owned by another process is never stolen; a failed lease frees the path', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  // Stand-in for a foreign live bridge (e.g. a concurrent `warm-oss-farm.sh scan`) on the same socket path.
  const foreign = createServer(s => s.end())
  await new Promise<void>(res => foreign.listen(relay.socketPath, () => res()))
  const inoForeign = statSync(relay.socketPath).ino
  try {
    await assert.rejects(leaseCaseCanary(relay, null), /held by another live bridge/)
    assert.equal(statSync(relay.socketPath).ino, inoForeign, 'foreign socket left intact')
  } finally {
    await new Promise<void>(res => foreign.close(() => res()))
  }
  // The rejected lease released its in-process slot: the next lease binds without waiting.
  const lease = await leaseCaseCanary(relay, null)
  assert.ok(statSync(relay.socketPath).isSocket())
  await lease.release()
})

test('relayed lease carries a Tier-B IMDS listener the run broker serves metadata on; operator IMDS pins win', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  assert.deepEqual(
    relayImdsListener({ host: '0.0.0.0', advertiseHost: 'host.docker.internal' }, {}),
    {
      host: '0.0.0.0',
      advertiseHost: 'host.docker.internal',
      port: 0,
    },
  )
  assert.equal(relayImdsListener(null, { KOVO_OOB_IMDS_BASE_URL: 'http://10.0.0.5:9' }), null)

  const pinned = await leaseCaseCanary(relay, null, { KOVO_OOB_IMDS_HOST: '10.0.0.5' })
  assert.equal(pinned.listener?.imds, undefined, 'an operator IMDS pin keeps the env in charge')
  await pinned.release()

  const lease = await leaseCaseCanary(relay, null, {})
  const broker = new CanaryBroker()
  t.after(async () => {
    await lease.release()
    await broker.stop()
    broker.closeOob()
  })
  assert.deepEqual(lease.listener?.imds, { host: '127.0.0.1', port: 0 })
  const info = await broker.startListener({ ...lease.listener! })
  assert.equal(info.imdsRunning, true)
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
