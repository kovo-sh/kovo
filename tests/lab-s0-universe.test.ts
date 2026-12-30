/**
 * The frozen `S_0` vocabulary, the outside-container DSN peers and the opaque sibling's TCP readiness.
 *
 * Only the engine CLI is scripted. The last case runs the exact probe argv against a real sibling on a real
 * `--internal` bridge: it runs under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then a missing daemon or image fails it.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import type { ContainerMeta } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { dsnAliasAnchors, readDsn } from '../src/server/runtime/lab/lab-db-anchor-peers.ts'
import { waitForOpaqueTcp } from '../src/server/runtime/lab/lab-fork-opaque-readiness.ts'
import {
  createLabNetworkOnSubnetSlot,
  releaseLabNetworkSubnet,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  type ForkSqlState,
  type FrozenStateDigest,
  hashFrozenStateDigest,
  type LabForkBackend,
  sha256HexDigest,
} from '../src/server/runtime/lab/lab-s0-universe.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { labRunLabels } from './helpers/lab-run-labels.ts'
import { kovoOwned } from './helpers/owner-labels.ts'

const execFileAsync = promisify(execFile)
const A = sha256HexDigest.parse('a'.repeat(64))
const B = sha256HexDigest.parse('b'.repeat(64))

test('a frozen state hashes by its arm and every part of it', () => {
  const states: FrozenStateDigest[] = [
    { kind: 'sql_only', sqlDigest: A },
    { kind: 'sql_only', sqlDigest: B },
    { kind: 'opaque_only', manifestDigest: A },
    { kind: 'opaque_only', manifestDigest: B },
    { kind: 'sql_and_opaque', sqlDigest: A, manifestDigest: B },
    { kind: 'sql_and_opaque', sqlDigest: B, manifestDigest: A },
    { kind: 'sql_and_opaque', sqlDigest: A, manifestDigest: A },
  ]
  const hashes = states.map(hashFrozenStateDigest)
  assert.equal(new Set(hashes).size, states.length)
  for (const hash of hashes) assert.equal(sha256HexDigest.parse(hash), hash)
  // Field order is no part of the state.
  assert.equal(
    hashFrozenStateDigest({ manifestDigest: B, sqlDigest: A, kind: 'sql_and_opaque' }),
    hashes[4],
  )
  const unknown = { kind: 'unread', sqlDigest: A } as unknown as FrozenStateDigest
  assert.throws(() => hashFrozenStateDigest(unknown))
})

test('only a lower-case SHA-256 digest is minted', () => {
  for (const raw of ['', 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), ` ${'a'.repeat(64)}`])
    assert.equal(sha256HexDigest.safeParse(raw).success, false, raw)
})

test('a SQL state without a connection does not type-check', () => {
  const none: ForkSqlState = { kind: 'none' }
  const sql: ForkSqlState = {
    kind: 'sql',
    connections: [{ engine: 'sqlite', container: 'app', file: '/data/app.db' }],
    gaps: [],
  }
  // @ts-expect-error the databases left out are always stated
  const gapless: ForkSqlState = { kind: 'sql', connections: sql.connections }
  // @ts-expect-error an empty connection list is `none`
  const empty: ForkSqlState = { kind: 'sql', connections: [], gaps: [] }
  // @ts-expect-error an unminted string is no digest
  const unminted: FrozenStateDigest = { kind: 'sql_only', sqlDigest: 'a'.repeat(64) }
  const backends = {
    sqlite_s0: true,
    cloned_server: true,
    opaque_s0: true,
    hybrid_sql_opaque: true,
    gate_copy: true,
  } satisfies Record<LabForkBackend, true>
  assert.deepEqual(
    [none.kind, sql.kind, gapless.kind, empty.kind, unminted.kind],
    ['none', 'sql', 'sql', 'sql', 'sql_only'],
  )
  assert.equal(Object.keys(backends).length, 5)
})

test('an env value anchors the outside container it names, and one that is not understood is a gap', async () => {
  const [WEB, STORE] = ['a'.repeat(64), 'b'.repeat(64)]
  const NET = 'net-app-a'
  const run = async (argv: readonly string[]): Promise<string> => {
    if (argv[0] === 'ps') return `${WEB}\n${STORE}\n`
    const networks = { n: { NetworkID: NET, Aliases: ['db'], DNSNames: null } }
    if (argv.some(arg => arg.includes('.Config.Env')))
      return JSON.stringify(['/store', [], '/', [], networks, null, 'private'])
    return JSON.stringify([STORE, networks])
  }
  const web = (dsn: string): ContainerMeta => ({
    ...{ id: WEB, name: 'web', workdir: '/', mounts: [], ram: { tmpfs: [], shm: 'mounted' } },
    env: new Map([['DB_DSN', dsn]]),
    endpoints: [{ network: NET, names: ['web'] }],
  })
  const read = async (dsn: string) => {
    const exec = { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS }
    const { anchored, gaps } = await dsnAliasAnchors(exec, [web(dsn)], AbortSignal.timeout(4_000))
    return [anchored.map(m => m.id), gaps.map(g => g.reason)]
  }
  assert.deepEqual(await read('postgres://u:p@db:5432/x'), [[STORE], []])
  assert.deepEqual(await read('u:p@tcp(db:3306)/x'), [[], ['dsn_unread']])
  assert.deepEqual(await read('postgres://u:p@elsewhere/x'), [[], []])
  assert.deepEqual(readDsn('db:5432'), { kind: 'read', hosts: new Set(['db']) })
})

const NETWORK = 'kovo-lab-forknet-x'
const SIBLING = 'kovo-lab-store-x'

/** An engine whose sibling is in `status`, addressed as `ip()` says, and whose probe containers answer as `dial` does. */
function scriptedEngine(ip: () => string, dial: () => string, status = 'running') {
  const runs: string[][] = []
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    if (args[0] === 'run') {
      runs.push([...args])
      return dial()
    }
    if (args.includes('{{json .NetworkSettings.Networks}}'))
      return JSON.stringify({ other: { IPAddress: '10.9.9.9' }, [NETWORK]: { IPAddress: ip() } })
    if (args[0] === 'inspect')
      return JSON.stringify({ Status: status, ExitCode: 3, OOMKilled: false })
    return ''
  }
  return { engine: { docker }, runs }
}

const waitOf = (timeoutMs: number, signal: AbortSignal = AbortSignal.timeout(10_000)) => ({
  ...{
    containerName: SIBLING,
    netnsContainer: SIBLING,
    network: NETWORK,
    ports: [6379, 6380] as const,
  },
  ...{ probeImage: LAB_PROXY_IMAGE_DEFAULT, labels: ['--label', 'dev.kovo.run=x'] },
  ...{ timeoutMs, signal },
})
const refused = (): never => {
  throw new Error('exit status 1')
}

test('a sibling is dialed on its own bridge once it has an address, until every port accepts', async () => {
  const addresses = ['', '10.1.0.5']
  let refusals = 1
  const { engine, runs } = scriptedEngine(
    () => addresses.shift() ?? '10.1.0.5',
    () => (refusals-- > 0 ? refused() : ''),
  )
  assert.deepEqual(await waitForOpaqueTcp(engine, waitOf(8_000)), { kind: 'ready' })
  assert.equal(runs.length, 2)
  for (const argv of runs) {
    assert.deepEqual(argv.slice(-3), ['10.1.0.5', '6379', '6380'])
    assert.equal(argv[argv.indexOf('--network') + 1], NETWORK)
    assert.ok(argv.includes('dev.kovo.run=x'))
  }
})

test('a silent sibling times out, a stopped one rejects, and an abort ends the wait', async () => {
  const silent = scriptedEngine(() => '10.1.0.5', refused)
  assert.equal((await waitForOpaqueTcp(silent.engine, waitOf(1))).kind, 'timed_out')

  const stopped = scriptedEngine(() => '', refused, 'exited')
  await assert.rejects(waitForOpaqueTcp(stopped.engine, waitOf(8_000)), /exitCode=3/)
  assert.equal(stopped.runs.length, 0)

  const cancel = new AbortController()
  const pending = waitForOpaqueTcp(silent.engine, waitOf(8_000, cancel.signal))
  cancel.abort(new Error('caller aborted'))
  await assert.rejects(pending, /caller aborted/)
})

test('real engine: ready only once every port accepts on the bridge', async t => {
  if (process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1')
    return t.skip('KOVO_REQUIRE_DOCKER_TESTS unset')
  const docker: DockerRunner = async (args, signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    return (await execFileAsync('docker', [...args], { signal, maxBuffer: Infinity })).stdout
  }
  const id = `${process.pid}-${Date.now().toString(36)}`
  const network = `kovo-lab-forknet-${id}`
  const names = { late: `kovo-lab-late-${id}`, loopback: `kovo-lab-loopback-${id}` }
  const signal = AbortSignal.timeout(60_000)
  const labels = labRunLabels(id)
  t.after(async () => {
    await execFileAsync('docker', ['rm', '--force', ...Object.values(names)]).catch(() => undefined)
    await execFileAsync('docker', ['network', 'rm', network]).catch(() => undefined)
    releaseLabNetworkSubnet(network)
  })
  await createLabNetworkOnSubnetSlot({
    ...{ docker, runId: id, networkName: network, serviceCount: 2, signal },
    extraLabelArgs: kovoOwned,
  })
  const start = (name: string, js: string): Promise<string> =>
    docker(
      [
        ...['run', '-d', '--pull=never', '--name', name, '--network', network, ...labels],
        ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
        ...[
          '--read-only',
          '--log-driver',
          'json-file',
          '--',
          LAB_PROXY_IMAGE_DEFAULT,
          'node',
          '-e',
          js,
        ],
      ],
      signal,
    )
  const server = "require('net').createServer(s=>s.end())"
  await start(names.late, `${server}.listen(7001);setTimeout(()=>${server}.listen(7002),1500)`)
  await start(names.loopback, `${server}.listen(7001,'127.0.0.1')`)
  const wait = { network, probeImage: LAB_PROXY_IMAGE_DEFAULT, labels, signal }
  const { late, loopback } = names
  const onBridge = {
    ...wait,
    containerName: late,
    netnsContainer: late,
    ports: [7001, 7002],
    timeoutMs: 30_000,
  } as const
  assert.deepEqual(await waitForOpaqueTcp({ docker }, onBridge), { kind: 'ready' })
  const hidden = {
    ...wait,
    containerName: loopback,
    netnsContainer: loopback,
    ports: [7001],
    timeoutMs: 3_000,
  } as const
  assert.equal((await waitForOpaqueTcp({ docker }, hidden)).kind, 'timed_out')
  await docker(['rm', '--force', late], signal)
  await assert.rejects(waitForOpaqueTcp({ docker }, onBridge), /no longer holds it/)
})
