/**
 * The AF_UNIX path limit is 107 bytes on Linux and 103 on macOS: one shared check, and its callers at this host's
 * limit. The sandbox relay, which works around a long path instead of refusing it, is in `builtin-sandbox-relay.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  FARM_OOB_RELAY_SOCKET,
  resolveFarmOobRelay,
} from '../scripts/lib/upper-bound-oob-relay.ts'
import { buildCanaryRelayConfig } from '../src/server/core/config/schema.ts'
import { unixSocketPathOverflow } from '../src/server/core/config/unix-socket-path.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'

const HOST_LIMIT = process.platform === 'darwin' ? 103 : 107

/** `<prefix>/aaa…<suffix>`, exactly `bytes` long. */
function pathOf(bytes: number, prefix = '', suffix = '.sock'): string {
  const path = `${prefix}/${'a'.repeat(bytes - prefix.length - 1 - suffix.length)}${suffix}`
  assert.equal(Buffer.byteLength(path), bytes)
  return path
}

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'spl-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

for (const [platform, maxBytes] of [
  ['linux', 107],
  ['darwin', 103],
] as const) {
  test(`${platform}: ${maxBytes} bytes fit, one more is refused with the real limit`, () => {
    assert.equal(unixSocketPathOverflow(pathOf(maxBytes), platform), null)
    const bytes = maxBytes + 1
    assert.deepEqual(unixSocketPathOverflow(pathOf(bytes), platform), { bytes, maxBytes })
    // Bytes, not characters: `é` is two bytes, so this path has only `maxBytes` characters.
    const accented = `/é${'a'.repeat(maxBytes - 2)}`
    assert.equal(accented.length, maxBytes)
    assert.deepEqual(unixSocketPathOverflow(accented, platform), { bytes, maxBytes })
  })
}

test('KOVO_CANARY_RELAY_SOCKET: the longest path passes, one byte more is refused', () => {
  const read = (path: string) => buildCanaryRelayConfig({ KOVO_CANARY_RELAY_SOCKET: path })
  assert.equal(read(pathOf(HOST_LIMIT)).relaySocketPath, pathOf(HOST_LIMIT))
  assert.throws(() => read(pathOf(HOST_LIMIT + 1)), {
    message:
      `KOVO_CANARY_RELAY_SOCKET is invalid: it is ${HOST_LIMIT + 1} bytes; ` +
      `AF_UNIX sun_path allows at most ${HOST_LIMIT}.`,
  })
})

test('farm OOB relay: the longest path resolves, one byte more gives no relay', t => {
  const base = scratch(t)
  const suffix = `/target/oob/${FARM_OOB_RELAY_SOCKET}`
  const farm = {
    personaSeed: { ssrf_canary: { oob_relay: { service: 'oob', url: 'http://198.18.0.10:8080' } } },
  }
  const resolveAt = (bytes: number) => {
    const stateDir = pathOf(bytes, base, suffix).slice(0, -suffix.length)
    mkdirSync(join(stateDir, 'target', 'oob'), { recursive: true })
    return resolveFarmOobRelay(stateDir, farm)
  }
  assert.equal(resolveAt(HOST_LIMIT)?.socketPath, pathOf(HOST_LIMIT, base, suffix))
  assert.equal(resolveAt(HOST_LIMIT + 1), null)
})

test('lab external host: the longest path really binds, one byte more is refused before binding', async t => {
  const base = scratch(t)
  const hostAt = async (bytes: number) => {
    const socketDir = pathOf(bytes, base, '/oidc.sock').slice(0, -'/oidc.sock'.length)
    mkdirSync(socketDir, { mode: 0o700 })
    const host = await LabExternalServicesHost.create(
      { issuer: 'http://idp.lab.test', tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 },
      {
        statePath: join(base, `${bytes}.json`),
        socketDir,
        loopback: 'disabled',
        nowMs: () => Date.now(),
      },
    )
    t.after(() => host.close())
    return host
  }
  const endpoints = await (await hostAt(HOST_LIMIT)).start()
  assert.equal(Buffer.byteLength(endpoints.oidc.socketPath), HOST_LIMIT)
  const tooLong = await hostAt(HOST_LIMIT + 1)
  await assert.rejects(tooLong.start(), new RegExp(`exceeds the ${HOST_LIMIT}-byte sun_path limit`))
})
