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
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  canaryHostListener,
  FARM_OOB_RELAY_SOCKET,
  leaseCaseCanary,
  operatorPinnedCanary,
  resolveFarmOobRelay,
} from '../scripts/lib/upper-bound-oob-relay.ts'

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
    const canary = createServer((req, res) => res.end(`seen ${req.url}`))
    await new Promise<void>(res => canary.listen(lease.listener?.port, '127.0.0.1', () => res()))
    t.after(() => canary.close())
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
    const listen = async (label: string, port: number | undefined) => {
      const srv = createServer((req, res) => res.end(`${label} ${req.url}`))
      await new Promise<void>(res => srv.listen(port, '127.0.0.1', () => res()))
      t.after(() => srv.close())
    }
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
