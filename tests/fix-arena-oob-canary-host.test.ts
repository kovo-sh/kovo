/**
 * Rung-1 (< 5s, no Docker, no LLM): the arena OOB listener advertises a container-reachable callback host resolved via
 * `resolveCanaryHost`, never `127.0.0.1`, even under `--local` (sandboxed `--local` targets run in containers whose
 * loopback is their own: the 7x `ECONNREFUSED` callback class). Loopback stays an explicit `KOVO_CANARY_HOST` opt-in.
 *
 * Injected interfaces use spare `127.0.0.0/8` addresses as stand-in bridge IPv4s so the bind is real and portable.
 */
import assert from 'node:assert/strict'
import { createConnection } from 'node:net'
import type { NetworkInterfaceInfo } from 'node:os'
import { describe, it } from 'node:test'
import { createArenaOobBroker, type ArenaOobBroker } from '../scripts/lib/arena-oob-broker.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const iface = (address: string, internal = false) =>
  ({
    address,
    netmask: '255.0.0.0',
    family: 'IPv4',
    mac: '00:00:00:00:00:00',
    internal,
    cidr: `${address}/8`,
  }) as const

const LO = { lo: [iface('127.0.0.1', true)] }

function mintedUrl(arena: ArenaOobBroker): URL {
  return new URL(arena.canaryBroker.issueReadbackToken('arena-oob-canary-host', 'probe').httpUrl)
}

/** A separate OS process (the stand-in containerized target) calls back to the minted URL. */
async function childCallbackStatus(
  t: Parameters<typeof spawnDisposable>[0],
  url: string,
): Promise<string> {
  const script =
    'fetch(process.argv[1]).then(r => process.stdout.write(String(r.status)), e => process.stdout.write(String(e?.cause?.code ?? e)))'
  const { child } = spawnDisposable(t, process.execPath, ['-e', script, url], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  let out = ''
  child.stdout?.on('data', (chunk: Buffer) => (out += chunk.toString()))
  await new Promise<void>(resolve => child.once('close', () => resolve()))
  return out
}

function connectOutcome(host: string, port: number): Promise<'connected' | string> {
  return new Promise(resolve => {
    const socket = createConnection({ host, port })
    socket.once('connect', () => {
      socket.destroy()
      resolve('connected')
    })
    socket.once('error', (err: NodeJS.ErrnoException) => resolve(err.code ?? String(err)))
  })
}

describe('arena OOB listener advertises a container-reachable canary host', () => {
  it('--local with a docker0 bridge binds and advertises the bridge IPv4, reachable from another process', async t => {
    const interfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = { ...LO, docker0: [iface('127.0.0.2')] }
    const arena = await createArenaOobBroker({ local: true, env: {}, interfaces })
    try {
      const url = mintedUrl(arena)
      assert.equal(url.hostname, '127.0.0.2')
      assert.equal(arena.canaryBroker.listenerInfo().host, '127.0.0.2')
      assert.equal(await childCallbackStatus(t, url.href), '200')
    } finally {
      await arena.close()
    }
  })

  it('without docker0, binds the wildcard and advertises the first container-reachable IPv4', async t => {
    const interfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = {
      ...LO,
      'br-arena': [iface('127.0.0.3')],
    }
    for (const local of [true, false]) {
      const arena = await createArenaOobBroker({ local, env: {}, interfaces })
      try {
        const url = mintedUrl(arena)
        assert.equal(url.hostname, '127.0.0.3', `local=${local}`)
        assert.equal(await childCallbackStatus(t, url.href), '200')
      } finally {
        await arena.close()
      }
    }
  })

  it('KOVO_CANARY_HOST / KOVO_CANARY_ADVERTISE_HOST overrides win; explicit 127.0.0.1 is loopback mode', async () => {
    const cases = [
      { env: { KOVO_CANARY_HOST: '127.0.0.4' }, advertised: '127.0.0.4' },
      {
        env: { KOVO_CANARY_HOST: '0.0.0.0', KOVO_CANARY_ADVERTISE_HOST: '127.0.0.5' },
        advertised: '127.0.0.5',
      },
      { env: { KOVO_CANARY_HOST: '0.0.0.0' }, advertised: '127.0.0.6' },
      { env: { KOVO_CANARY_HOST: '127.0.0.1' }, advertised: '127.0.0.1' },
    ]
    const interfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = { ...LO, eth0: [iface('127.0.0.6')] }
    for (const c of cases) {
      const arena = await createArenaOobBroker({ local: true, env: c.env, interfaces })
      try {
        const url = mintedUrl(arena)
        assert.equal(url.hostname, c.advertised, JSON.stringify(c.env))
        assert.equal((await fetch(url)).status, 200)
      } finally {
        await arena.close()
      }
    }
  })

  it('--local with no container-reachable IPv4 fails closed instead of advertising 127.0.0.1', async () => {
    await assert.rejects(
      createArenaOobBroker({ local: true, env: {}, interfaces: LO }),
      /no container-reachable host IPv4/,
    )
  })

  it('close() releases the listener: the bound port refuses connections afterwards', async () => {
    const arena = await createArenaOobBroker({
      local: true,
      env: {},
      interfaces: { ...LO, docker0: [iface('127.0.0.7')] },
    })
    const port = arena.canaryBroker.listenerInfo().port
    assert.ok(typeof port === 'number' && port > 0)
    assert.equal(await connectOutcome('127.0.0.7', port), 'connected')
    await arena.close()
    assert.equal(arena.canaryBroker.listenerInfo().running, false)
    assert.equal(await connectOutcome('127.0.0.7', port), 'ECONNREFUSED')
  })
})
