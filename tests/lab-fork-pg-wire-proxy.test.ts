import assert from 'node:assert/strict'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import { after, describe, test } from 'node:test'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  listenDisposableStream,
  spawnDisposable,
} from '../src/server/runtime/disposable-handles.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  LAB_FORK_PG_WIRE_PROXY_SCRIPT,
  buildPgWireProxyRunArgs,
  envContainsLivePgIp,
  inspectPgServerEndpoint,
  pgStartupStep,
  startPgWireProxyServer,
} from '../src/server/runtime/lab/lab-fork-pg-wire-proxy.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const PROTOCOL_V3 = 196608
const DB_MAP = new Map([
  ['app', 'kovo_fork_app'],
  ['postgres', 'kovo_fork_pg'],
])

function startupMessage(
  params: readonly (readonly [string, string])[],
  version = PROTOCOL_V3,
): Buffer {
  const body = Buffer.concat([
    ...params.flatMap(([k, v]) => [Buffer.from(`${k}\0${v}\0`, 'utf8')]),
    Buffer.alloc(1),
  ])
  const head = Buffer.alloc(8)
  head.writeUInt32BE(body.length + 8, 0)
  head.writeUInt32BE(version, 4)
  return Buffer.concat([head, body])
}

function codePacket(code: number, len = 8): Buffer {
  const b = Buffer.alloc(len)
  b.writeUInt32BE(len, 0)
  b.writeUInt32BE(code, 4)
  return b
}

function parseStartup(packet: Buffer): [string, string][] {
  assert.equal(packet.readUInt32BE(0), packet.length)
  assert.equal(packet.readUInt32BE(4), PROTOCOL_V3)
  const parts = packet
    .subarray(8, packet.length - 2)
    .toString('utf8')
    .split('\0')
  const pairs: [string, string][] = []
  for (let i = 0; i < parts.length; i += 2) pairs.push([parts[i]!, parts[i + 1]!])
  return pairs
}

/** Fake PostgreSQL upstream: records every connection's bytes, answers `ok` after a full packet, then echoes. */
async function fakeUpstream(scope: RunScope) {
  const conns: Buffer[] = []
  const listener = await listenDisposableStream(
    scope,
    sock => {
      const at = conns.push(Buffer.alloc(0)) - 1
      let greeted = false
      sock.on('error', () => sock.destroy())
      sock.on('data', (chunk: Buffer) => {
        if (greeted) return void sock.write(chunk)
        conns[at] = Buffer.concat([conns[at]!, chunk])
        const buf = conns[at]!
        if (buf.length >= 4 && buf.length >= buf.readUInt32BE(0)) {
          greeted = true
          sock.write('ok')
        }
      })
    },
    { host: '127.0.0.1', port: 0 },
  )
  assert.equal(listener.kind, 'tcp')
  return { port: listener.kind === 'tcp' ? listener.port : 0, conns }
}

/** A client socket with an exact-length reader and a close-collector. */
async function dial(port: number) {
  const sock: Socket = connect(port, '127.0.0.1')
  await new Promise<void>((resolve, reject) => sock.once('connect', resolve).once('error', reject))
  let buf = Buffer.alloc(0)
  let wake = (): void => undefined
  sock.on('data', (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk])
    wake()
  })
  const closed = new Promise<void>(resolve => sock.once('close', () => resolve()))
  sock.on('error', () => undefined)
  return {
    sock,
    async read(n: number): Promise<Buffer> {
      while (buf.length < n) await new Promise<void>(resolve => (wake = resolve))
      const out = buf.subarray(0, n)
      buf = buf.subarray(n)
      return out
    },
    async untilClosed(): Promise<Buffer> {
      await closed
      return buf
    },
  }
}

function errorFields(reply: Buffer): Map<string, string> {
  assert.equal(String.fromCharCode(reply[0]!), 'E')
  assert.equal(reply.readUInt32BE(1), reply.length - 1)
  const fields = new Map<string, string>()
  for (const part of reply
    .subarray(5, reply.length - 2)
    .toString('utf8')
    .split('\0'))
    fields.set(part[0]!, part.slice(1))
  return fields
}

describe('pg wire proxy over loopback TCP', async () => {
  const scope = new RunScope()
  after(() => scope.dispose())
  const upstream = await fakeUpstream(scope)
  const proxy = await startPgWireProxyServer({
    listenHost: '127.0.0.1',
    listenPort: 0,
    upstreamHost: '127.0.0.1',
    upstreamPort: upstream.port,
    dbMap: DB_MAP,
  })
  scope.defer(() => proxy.close())

  async function roundTrip(first: readonly Buffer[], startup: Buffer): Promise<[string, string][]> {
    const before = upstream.conns.length
    const c = await dial(proxy.port)
    for (const b of first) {
      c.sock.write(b)
      assert.equal((await c.read(1)).toString('latin1'), 'N')
    }
    // Split the startup packet across writes: the codec reassembles before deciding.
    c.sock.write(startup.subarray(0, 3))
    await delay(5)
    c.sock.write(startup.subarray(3))
    assert.equal((await c.read(2)).toString(), 'ok')
    c.sock.write('ping')
    assert.equal((await c.read(4)).toString(), 'ping')
    c.sock.destroy()
    assert.equal(upstream.conns.length, before + 1)
    return parseStartup(upstream.conns[before]!)
  }

  test('rewrites database app -> kovo_fork_app, preserving every other parameter in order', async () => {
    const got = await roundTrip(
      [],
      startupMessage([
        ['user', 'app'],
        ['database', 'app'],
        ['application_name', 'svc'],
        ['options', '-c search_path=x'],
      ]),
    )
    assert.deepEqual(got, [
      ['user', 'app'],
      ['database', 'kovo_fork_app'],
      ['application_name', 'svc'],
      ['options', '-c search_path=x'],
    ])
  })

  test('rewrites database postgres -> kovo_fork_pg', async () => {
    const got = await roundTrip(
      [],
      startupMessage([
        ['user', 'postgres'],
        ['database', 'postgres'],
      ]),
    )
    assert.deepEqual(got, [
      ['user', 'postgres'],
      ['database', 'kovo_fork_pg'],
    ])
  })

  test('an omitted database defaults to the user and is added explicitly', async () => {
    const got = await roundTrip([], startupMessage([['user', 'app']]))
    assert.deepEqual(got, [
      ['user', 'app'],
      ['database', 'kovo_fork_app'],
    ])
  })

  test('SSLRequest and GSSENCRequest are answered N, then the startup message is rewritten', async () => {
    const msg = startupMessage([
      ['user', 'app'],
      ['database', 'app'],
    ])
    const expected = [
      ['user', 'app'],
      ['database', 'kovo_fork_app'],
    ]
    assert.deepEqual(await roundTrip([codePacket(80877103)], msg), expected)
    assert.deepEqual(await roundTrip([codePacket(80877104)], msg), expected)
    assert.deepEqual(await roundTrip([codePacket(80877104), codePacket(80877103)], msg), expected)
  })

  test('a CancelRequest is forwarded verbatim', async () => {
    const before = upstream.conns.length
    const cancel = codePacket(80877102, 16)
    cancel.writeUInt32BE(4242, 8)
    cancel.writeUInt32BE(0xdeadbeef, 12)
    const c = await dial(proxy.port)
    c.sock.write(cancel)
    assert.equal((await c.read(2)).toString(), 'ok')
    c.sock.destroy()
    assert.deepEqual(upstream.conns[before], cancel)
  })

  async function refused(bytes: Buffer, reason: RegExp): Promise<void> {
    const before = upstream.conns.length
    const c = await dial(proxy.port)
    c.sock.write(bytes)
    const fields = errorFields(await c.untilClosed())
    assert.equal(fields.get('S'), 'FATAL')
    assert.equal(fields.get('V'), 'FATAL')
    assert.equal(fields.get('C'), '28000')
    assert.match(fields.get('M') ?? '', reason)
    await delay(20)
    assert.equal(upstream.conns.length, before, 'no upstream connection was opened')
  }

  test('fails closed on an unmapped database without dialing upstream', async () => {
    await refused(
      startupMessage([
        ['user', 'app'],
        ['database', 'other_live_db'],
      ]),
      /other_live_db.*no fork/,
    )
    await refused(startupMessage([['user', 'other_role']]), /other_role.*no fork/)
    await refused(
      startupMessage([
        ['user', 'app'],
        ['database', 'constructor'],
      ]),
      /no fork/,
    )
    await refused(
      startupMessage([
        ['user', 'app'],
        ['database', '__proto__'],
      ]),
      /no fork/,
    )
    await refused(
      startupMessage([
        ['user', 'app'],
        ['database', 'kovo_fork_app'],
      ]),
      /no fork/,
    )
    await refused(startupMessage([['application_name', 'x']]), /no database or user/)
  })

  test('fails closed on malformed, foreign-protocol or oversized startup packets', async () => {
    await refused(startupMessage([['user', 'app']], 131072), /unsupported frontend protocol 2\.0/)
    await refused(startupMessage([['user', 'app']], 196610), /unsupported frontend protocol 3\.2/)
    await refused(codePacket(PROTOCOL_V3, 20_000), /invalid startup packet length 20000/)
    const tiny = codePacket(PROTOCOL_V3)
    tiny.writeUInt32BE(4, 0)
    await refused(tiny, /invalid startup packet length 4/)
    const unterminated = startupMessage([['user', 'app']])
    unterminated[unterminated.length - 1] = 0x41
    await refused(unterminated, /value|terminator/)
    await refused(
      startupMessage([
        ['user', 'app'],
        ['database', 'app'],
        ['database', 'other'],
      ]),
      /duplicate startup parameter database/,
    )
    await refused(
      startupMessage([
        ['user', 'app'],
        ['replication', 'true'],
      ]),
      /replication/,
    )
    await refused(
      Buffer.concat([codePacket(80877103), startupMessage([['user', 'app']])]),
      /after ssl/,
    )
    await refused(codePacket(80877102, 12), /cancel/)
    // A direct-TLS ClientHello reads as an impossible length.
    await refused(Buffer.from([0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01]), /length/)
  })
})

test('a repeated encryption request is refused by the codec', () => {
  const step = pgStartupStep(codePacket(80877103), { app: 'kovo_fork_app' }, ['ssl'])
  assert.deepEqual(step, { kind: 'refuse', reason: 'repeated ssl request' })
})

test('startPgWireProxyServer refuses a fork map that aliases a live database', async () => {
  for (const dbMap of [
    new Map([['app', 'app']]),
    new Map([
      ['app', 'f'],
      ['other', 'f'],
    ]),
    new Map([
      ['app', 'other'],
      ['other', 'f'],
    ]),
    new Map<string, string>(),
  ])
    await assert.rejects(
      startPgWireProxyServer({
        listenHost: '127.0.0.1',
        listenPort: 0,
        upstreamHost: '127.0.0.1',
        upstreamPort: 1,
        dbMap,
      }),
      /pg wire proxy/,
    )
})

test('the sidecar script runs the same codec in a real node process', async () => {
  const scope = new RunScope()
  try {
    const upstream = await fakeUpstream(scope)
    // A free loopback port for the script (it binds the port itself, as in its container).
    const probe = await listenDisposableStream(scope, s => s.destroy(), {
      host: '127.0.0.1',
      port: 0,
    })
    const listenPort = probe.kind === 'tcp' ? probe.port : assert.fail('tcp probe')
    await probe.close()
    const config = {
      listenPort,
      upstreamHost: '127.0.0.1',
      upstreamPort: upstream.port,
      dbMap: { app: 'kovo_fork_app' },
    }
    const { child } = spawnDisposable(
      scope,
      process.execPath,
      ['-e', LAB_FORK_PG_WIRE_PROXY_SCRIPT, JSON.stringify(config)],
      { stdio: ['ignore', 'ignore', 'pipe'] },
    )
    let stderr = ''
    child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
    let c: Awaited<ReturnType<typeof dial>> | null = null
    for (let attempt = 0; c === null; attempt += 1) {
      assert.equal(child.exitCode, null, `sidecar script exited: ${stderr}`)
      c = await dial(listenPort).catch(async (err: unknown) => {
        if (attempt > 100) throw err
        await delay(20)
        return null
      })
    }
    c.sock.write(codePacket(80877103))
    assert.equal((await c.read(1)).toString('latin1'), 'N')
    c.sock.write(startupMessage([['user', 'app']]))
    assert.equal((await c.read(2)).toString(), 'ok')
    c.sock.destroy()
    assert.deepEqual(parseStartup(upstream.conns[0]!), [
      ['user', 'app'],
      ['database', 'kovo_fork_app'],
    ])
    const r = await dial(listenPort)
    r.sock.write(
      startupMessage([
        ['user', 'app'],
        ['database', 'live'],
      ]),
    )
    assert.equal(errorFields(await r.untilClosed()).get('C'), '28000')
    assert.equal(upstream.conns.length, 1)
  } finally {
    await scope.dispose()
  }
})

test('envContainsLivePgIp finds a live IPv4 as a distinct address only', () => {
  const ips = ['172.18.0.2']
  assert.equal(envContainsLivePgIp({ DB_HOST: '172.18.0.2' }, ips), true)
  assert.equal(
    envContainsLivePgIp({ DATABASE_URL: 'postgres://u:p@172.18.0.2:5432/app' }, ips),
    true,
  )
  assert.equal(envContainsLivePgIp({ X: 'a', HOSTS: 'db,172.18.0.2' }, ips), true)
  assert.equal(envContainsLivePgIp({ DB_HOST: '172.18.0.20' }, ips), false)
  assert.equal(envContainsLivePgIp({ DB_HOST: '172.18.0.21', B: '1172.18.0.2' }, ips), false)
  assert.equal(envContainsLivePgIp({ DB_HOST: 'postgres' }, ips), false)
  assert.equal(envContainsLivePgIp({ A: '172.18.0.20', B: '172.18.0.2.' }, ips), true)
})

test('buildPgWireProxyRunArgs is SANDBOX-RULE hardened (relay role)', () => {
  const args = buildPgWireProxyRunArgs({
    runId: 'run-1',
    containerName: 'kovo-lab-pgwire-abc',
    networkName: 'app_default',
    listenPort: 5432,
    upstreamHost: '172.18.0.2',
    upstreamPort: 5432,
    dbMap: DB_MAP,
    proxyImage: 'node:24-bookworm-slim',
    ownerLabels: { 'dev.kovo.owner': 'test' },
  })
  assert.equal(assertSandboxRuleArgv(args, 'relay'), 'run')
  const at = (flag: string): string | undefined => args[args.indexOf(flag) + 1]
  assert.equal(at('--user'), '65534:65534')
  assert.equal(at('--cap-drop'), 'ALL')
  assert.equal(at('--log-driver'), 'none')
  assert.ok(args.includes('--read-only'))
  assert.ok(!args.some(a => a.startsWith('--publish') || a === '-p'))
  assert.equal(args.at(-2), LAB_FORK_PG_WIRE_PROXY_SCRIPT)
  assert.deepEqual(JSON.parse(args.at(-1)!), {
    listenPort: 5432,
    upstreamHost: '172.18.0.2',
    upstreamPort: 5432,
    dbMap: { app: 'kovo_fork_app', postgres: 'kovo_fork_pg' },
  })
  assert.throws(
    () =>
      buildPgWireProxyRunArgs({
        runId: 'run-1',
        containerName: 'kovo-lab-pgwire-abc',
        networkName: 'app_default',
        listenPort: 5432,
        upstreamHost: '8.8.8.8',
        upstreamPort: 5432,
        dbMap: DB_MAP,
        proxyImage: 'node:24-bookworm-slim',
        ownerLabels: { 'dev.kovo.owner': 'test' },
      }),
    /private bridge/,
  )
})

test('inspectPgServerEndpoint reads engine-attested names, IPv4s and SHOW port', async () => {
  const id = 'abcdef0123456789'.repeat(4)
  const calls: string[][] = []
  const networks = {
    app_default: {
      NetworkID: 'n1',
      IPAddress: '172.18.0.2',
      Aliases: ['db'],
      DNSNames: ['app-db-1', 'db', id.slice(0, 12)],
    },
    other: { NetworkID: 'n2', IPAddress: '10.88.0.7', Aliases: null, DNSNames: ['app-db-1'] },
  }
  const exec: DbPlantExecutor = {
    async run(argv) {
      calls.push([...argv])
      return argv[0] === 'inspect' ? JSON.stringify([id, '/app-db-1', networks]) : '5433\n'
    },
  }
  const conn = {
    engine: 'postgres',
    container: 'app-db-1',
    user: 'postgres',
    database: 'postgres',
    auth: { kind: 'container_local' },
  } as const
  const endpoint = await inspectPgServerEndpoint(
    exec,
    'app_default',
    conn,
    AbortSignal.timeout(5_000),
  )
  assert.deepEqual(endpoint, {
    aliases: ['abcdef012345', 'app-db-1', 'db'],
    ipv4s: ['10.88.0.7', '172.18.0.2'],
    port: 5433,
    upstreamHost: '172.18.0.2',
  })
  assert.ok(calls.some(argv => argv.includes('--command=SHOW port')))
  await assert.rejects(
    inspectPgServerEndpoint(exec, 'missing_net', conn, AbortSignal.timeout(5_000)),
    /0 endpoints on missing_net/,
  )
})
