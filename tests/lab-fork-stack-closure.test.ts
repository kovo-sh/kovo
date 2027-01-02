/**
 * The closed stack of a fork's primary (hermetic, no Docker; the engine CLI is the wire boundary, scripted from
 * `docker inspect` documents, and every argv passes the sandbox rule):
 *
 *   - the walk follows shared networks, shared written data and joined network namespaces over any number of hops, and
 *     reads no compose label;
 *   - it stops at Kovo's own containers, another run's and operator-attested sidecars, and refuses when one of them writes
 *     what the stack mounts;
 *   - a stopped container is no member, and a stopped writer is reported with its times;
 *   - mounts are read strictly: subpaths from `HostConfig.Mounts`, none that leaves its volume, no guessed `RW`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { EngineLocality } from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import { readForkMounts, sourceKeyOfMount } from '../src/server/runtime/lab/lab-fork-host-paths.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type {
  CloseStackInput,
  ClosedStack,
} from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  sqliteClientArgv,
  sqliteClientProbeArgv,
  sqliteSessionArgv,
} from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { bridgePeersOf } from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import { labHelperRunLabels } from '../src/server/runtime/lab/lab-labels.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { renderGoJson } from './helpers/go-json-template.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { realPath, sqliteFiles } from './helpers/sqlite-archives.ts'

const RUN_ID = 'run-closure'
const REMOTE = { kind: 'remote', detail: 'another host' } as const
const LOCAL = { kind: 'local' } as const

type Doc = Record<string, unknown>
interface Spec {
  readonly name: string
  /** Network name to the aliases answered there. */
  readonly nets?: Readonly<Record<string, readonly string[]>>
  readonly mounts?: readonly Doc[]
  readonly requested?: readonly Doc[]
  readonly mode?: string
  readonly labels?: Readonly<Record<string, string>>
  readonly state?: Doc
  /** Answered as it is, in place of the document the other fields describe. */
  readonly raw?: Doc
}

const vol = (Name: string, Destination: string, RW = true): Doc => ({
  ...{ Type: 'volume', Name, Destination, RW },
  Source: `/var/lib/docker/volumes/${Name}/_data`,
})
const bind = (Source: string, Destination: string, RW = true): Doc => ({
  ...{ Type: 'bind', Source, Destination, RW },
})
const EXITED = {
  ...{ Running: false, Paused: false, Restarting: false, Pid: 0, ExitCode: 0 },
  ...{ StartedAt: '2026-12-01T00:00:00Z', FinishedAt: '2026-12-01T00:00:05Z' },
}
const kovo = (run: string, more: Readonly<Record<string, string>> = {}) => ({
  ...{ 'dev.kovo.lab': '1', 'dev.kovo.run': run },
  ...more,
})

const docOf = ({ name, nets = {}, mounts = [], requested, mode, labels = {}, state }: Spec) => ({
  Id: idOf(name),
  Name: `/${name}`,
  State: state ?? { Running: true, Paused: false, Restarting: false, Pid: 4242, StartedAt: 't' },
  Config: { Hostname: idOf(name).slice(0, 12), Domainname: '', Labels: labels },
  HostConfig: { NetworkMode: mode ?? Object.keys(nets)[0] ?? 'none', Mounts: requested ?? null },
  Mounts: mounts,
  NetworkSettings: {
    SandboxKey: `/run/netns/${name}`,
    Networks: Object.fromEntries(
      Object.entries(nets).map(([net, Aliases]) => [net, { NetworkID: idOf(net), Aliases }]),
    ),
  },
})

/** Close the stack around the first of `specs`. */
async function close(
  specs: readonly Spec[],
  over: Partial<CloseStackInput> = {},
  locality: EngineLocality = REMOTE,
) {
  const docs = new Map(specs.map(spec => [idOf(spec.name), spec.raw ?? docOf(spec)]))
  const run = async (argv: readonly string[], signal: AbortSignal): Promise<string> => {
    signal.throwIfAborted()
    assertSandboxRuleArgv([...argv], 'lab')
    if (argv[0] === 'ps') return [...docs.keys()].join('\n')
    assert.deepEqual(argv.slice(0, 3), ['inspect', '--type', 'container'])
    return JSON.stringify(argv.slice(3).map(id => docs.get(id)))
  }
  const name = specs[0]?.name ?? ''
  return closeStack(
    { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    {
      ...{ runId: RUN_ID, primary: { name, id: idOf(name) }, serverIds: new Set<string>() },
      ...{ externalBridgePeerIds: new Set<string>(), hostOwnedMounts: [] },
      mountCache: { locality: async () => locality },
      signal: AbortSignal.timeout(5_000),
      ...over,
    },
  )
}

async function closed(...args: Parameters<typeof close>): Promise<ClosedStack> {
  const closure = await close(...args)
  assert.ok(closure.kind === 'closed', JSON.stringify(closure))
  return closure.stack
}
async function refused(fault: string, detail: RegExp, ...args: Parameters<typeof close>) {
  const closure = await close(...args)
  assert.ok(closure.kind === 'unsettled', 'the stack closed')
  assert.equal(closure.fault, fault)
  assert.match(closure.detail, detail)
}
const namesOf = (stack: ClosedStack): string[] => stack.members.map(({ name }) => name).sort()

const WEB: Spec = { name: 'web', nets: { app: ['web'] }, mounts: [vol('uploads', '/var/uploads')] }
const WORKER: Spec = { name: 'worker', mounts: [vol('uploads', '/data')] }

test('app-web-worker: a shared volume closes web and worker over one source; the finished migrate is only reported', async () => {
  const migrate = { name: 'migrate', mounts: [vol('uploads', '/var/uploads')], state: EXITED }
  const reader = { name: 'reader', mounts: [vol('uploads', '/in', false)], state: EXITED }
  const stranger = { name: 'stranger', nets: { other: [] }, mounts: [vol('else', '/x')] }
  const stack = await closed([WEB, WORKER, migrate, reader, stranger])
  assert.deepEqual(
    stack.members.map(({ name, role }) => [name, role]),
    [
      ['web', 'primary'],
      ['worker', 'sibling'],
    ],
  )
  assert.deepEqual(
    [...stack.sources],
    [['volume:uploads', { holders: [idOf('web'), idOf('worker')], written: true }]],
  )
  assert.deepEqual(stack.stoppedWriters, [
    {
      ...{ id: idOf('migrate'), name: 'migrate', sources: ['volume:uploads'] },
      ...{ startedAt: EXITED.StartedAt, finishedAt: EXITED.FinishedAt },
    },
  ])
  assert.deepEqual(stack.boundary, [])
})

test('a whole volume and a subpath of it are one source; read-only holders alone join nothing', async () => {
  const jobs = {
    ...{ name: 'worker', mounts: [vol('uploads', '/jobs')] },
    requested: [{ Type: 'volume', Target: '/jobs/', VolumeOptions: { Subpath: 'a/./jobs/' } }],
  }
  const stack = await closed([WEB, jobs])
  assert.deepEqual([...stack.sources.keys()], ['volume:uploads'])
  const mount = stack.members.find(({ name }) => name === 'worker')?.mounts[0]
  assert.deepEqual(mount, {
    ...{ kind: 'volume', name: 'uploads', subpath: 'a/jobs', target: '/jobs', readOnly: false },
  })
  const reads = (name: string) => ({
    ...{ name, mounts: [vol('certs', '/certs', false), bind('/etc/localtime', '/tz', false)] },
  })
  assert.deepEqual(namesOf(await closed([reads('web'), reads('other')])), ['web'])
})

test('app-multi-net: transitive peers close over every network, with no compose label anywhere', async () => {
  const stack = await closed(
    [
      { name: 'web', nets: { frontend: ['web'] } },
      { name: 'redis', nets: { backend: ['redis'] } },
      { name: 'db', nets: { backend: ['db', 'postgres'] } },
      { name: 'api', nets: { frontend: ['api'], backend: ['api-internal'] } },
      { name: 'batch', mounts: [vol('spool', '/spool', false)] },
      { name: 'api-files', mode: `container:${idOf('api')}`, mounts: [vol('spool', '/spool')] },
      { name: 'lonely', nets: { elsewhere: ['db'] } },
      { name: 'on-host', mode: 'host' },
    ],
    { serverIds: new Set([idOf('db')]) },
  )
  assert.deepEqual(namesOf(stack), ['api', 'api-files', 'batch', 'db', 'redis', 'web'])
  assert.deepEqual([...stack.networks].sort(), [idOf('backend'), idOf('frontend')].sort())
  const byName = new Map(stack.members.map(member => [member.name, member]))
  assert.equal(byName.get('db')?.role, 'server')
  assert.deepEqual(byName.get('api-files')?.netns, { kind: 'joined', owner: idOf('api') })
  assert.deepEqual(byName.get('api')?.netns, {
    kind: 'segments',
    endpoints: [
      { network: idOf('frontend'), aliases: ['api', idOf('api').slice(0, 12)].sort() },
      {
        network: idOf('backend'),
        aliases: ['api', 'api-internal', idOf('api').slice(0, 12)].sort(),
      },
    ],
    hostIdentity: { hostname: idOf('api').slice(0, 12), domainname: '' },
  })
})

test('containers without a network are no neighbours through the engine network `none`', async () => {
  const none = { none: [] }
  const stack = await closed([
    { name: 'web', mode: 'none', nets: none },
    { name: 'other', mode: 'none', nets: none },
  ])
  assert.deepEqual(namesOf(stack), ['web'])
  assert.deepEqual(stack.networks, [])
})

test('the walk stops at Kovo containers, other runs and attested sidecars, but not at a booted lab service', async () => {
  const both = { app: [], beyond: [] }
  const stack = await closed(
    [
      { ...WEB, labels: kovo(RUN_ID, { 'dev.kovo.service': 'web' }) },
      { name: 'svc', nets: { app: ['svc'] }, labels: kovo(RUN_ID, { 'dev.kovo.service': 'svc' }) },
      { name: 'relay', nets: both, labels: kovo(RUN_ID, { 'dev.kovo.role': 'proxy' }) },
      {
        ...{ name: 'tap', nets: both },
        labels: kovo(RUN_ID, { 'dev.kovo.service': 'db', 'dev.kovo.role': 'db-tap' }),
      },
      { name: 'foreign', nets: both, labels: kovo('run-other', { 'dev.kovo.service': 'web' }) },
      { name: 'sidecar', nets: { app: ['mailbox'], beyond: [] } },
      { name: 'behind', nets: { beyond: ['behind'] } },
    ],
    { externalBridgePeerIds: new Set([idOf('sidecar')]) },
  )
  assert.deepEqual(namesOf(stack), ['svc', 'web'])
  assert.deepEqual(stack.networks, [idOf('app')])
  assert.deepEqual(
    stack.boundary.map(({ name, kind, role }) => [name, kind, role]),
    [
      ['relay', 'run_infrastructure', 'proxy'],
      ['tap', 'run_infrastructure', 'db-tap'],
      ['foreign', 'other_kovo_run', null],
      ['sidecar', 'external_bridge_peer', null],
    ],
  )
  assert.ok(stack.boundary[3]?.endpoints[0]?.aliases.includes('mailbox'))
})

test('a running writer no fork may pause refuses the stack; one that only reads does not', async () => {
  const foreign = (RW: boolean): Spec => ({
    ...{ name: 'foreign', mounts: [vol('uploads', '/u', RW)], labels: kovo('run-other') },
  })
  await refused('fork_mounts_unattested', /foreign.*writes volume:uploads/, [WEB, foreign(true)])
  assert.deepEqual(namesOf(await closed([WEB, foreign(false)])), ['web'])
  const sidecar = { name: 'sidecar', mounts: [vol('uploads', '/u')] }
  const attested = { externalBridgePeerIds: new Set([idOf('sidecar')]) }
  await refused('fork_mounts_unattested', /sidecar/, [WEB, sidecar], attested)
  const serverIds = new Set([idOf('worker')])
  await refused('fork_mounts_unattested', /SQL server worker/, [WEB, WORKER], { serverIds })
  const onHost = { ...WORKER, mode: 'host' }
  await refused('fork_peers_unattested', /namespace host/, [WEB, onHost])
})

test('a SQLite helper of this run is its infrastructure; an unlabelled one or one of another run is not', async () => {
  const labelsOf = (run: string) =>
    Object.fromEntries(
      labHelperRunLabels(run, 'sqlite-helper')
        .filter(arg => arg !== '--label')
        .map(label => label.split('=')),
    )
  const helper = (labels: Spec['labels'] = {}, RW = false): Spec => ({
    ...{ name: 'helper', mode: 'none', nets: { none: [] }, labels },
    mounts: [vol('uploads', '/var/uploads', RW)],
  })
  const boundaryOf = (stack: ClosedStack) => stack.boundary.map(({ kind, role }) => [kind, role])

  const own = await closed([WEB, helper(labelsOf(RUN_ID))])
  assert.deepEqual(namesOf(own), ['web'])
  assert.deepEqual(boundaryOf(own), [['run_infrastructure', 'sqlite-helper']])
  assert.deepEqual(bridgePeersOf(own, []), { peers: [], refused: [] })

  // A sibling of the target: `S_0` has to hold a copy of it, or the fork is refused.
  const unlabelled = await closed([WEB, helper()])
  assert.deepEqual(namesOf(unlabelled), ['helper', 'web'])
  assert.deepEqual(unlabelled.boundary, [])

  const other = await closed([WEB, helper(labelsOf('run-other'))])
  assert.deepEqual(boundaryOf(other), [['other_kovo_run', 'sqlite-helper']])
  // The labels excuse no writer, whichever run it is of.
  for (const run of [RUN_ID, 'run-other'])
    await refused('fork_mounts_unattested', /helper.*writes volume:uploads/, [
      WEB,
      helper(labelsOf(run), true),
    ])
})

test('attached compose stack: every SQLite helper of the run is its own to its forks, and foreign to another run', async t => {
  const FILE = '/data/app.db'
  const web: Spec = {
    ...{ name: 'web', nets: { app: ['web'] }, mounts: [vol('data', '/data')] },
    labels: { 'com.docker.compose.project': 'app-a' },
  }
  const doc = docOf(web)
  const answered = {
    ...doc,
    Config: { ...doc.Config, Env: [], WorkingDir: '/srv' },
    HostConfig: { ...doc.HostConfig, Tmpfs: null, IpcMode: 'private' },
    NetworkSettings: {
      ...doc.NetworkSettings,
      Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18090' }] },
    },
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      assertSandboxRuleArgv([...argv], 'lab')
      if (argv[0] === 'ps') return `${idOf('web')}\n`
      if (argv[0] === 'inspect') return renderGoJson(argv[argv.indexOf('--format') + 1]!, answered)
      return realPath(argv) ?? assert.fail(argv.join(' '))
    },
    ...{ listSqliteFiles: sqliteFiles([FILE]), readSession: HERMETIC_READS },
  }
  const origin = 'http://127.0.0.1:18090'
  const scopeOf = (runId: string) => ({ kind: 'attach_origin', runId, origin }) as const
  /** The run's one database, as its row snapshots and its forks both find it. */
  const databaseOf = async (runId: string) => {
    const conn: DbConnection = { engine: 'sqlite', container: idOf('web'), file: FILE, runId }
    const none = new Set<string>()
    assert.deepEqual(await discoverKovoLabDbConnections(exec, scopeOf(runId), t.signal, none), {
      ...{ conns: [conn], gaps: [] },
    })
    assert.deepEqual(await discoverAttachLiveDbs(exec, scopeOf(runId), t.signal, none), {
      ...{ kind: 'discovered', conns: [conn] },
    })
    return conn
  }
  /** The container the engine runs for a helper's `argv`: its labels, and the app's volumes as it asked for them. */
  const started = (argv: readonly string[]): Spec => {
    const valuesOf = (flag: string) => argv.filter((_, at) => argv[at - 1] === flag)
    const [from = ''] = valuesOf('--volumes-from')
    assert.ok([idOf('web'), `${idOf('web')}:ro`].includes(from))
    return {
      ...{ name: 'helper', mode: 'none', nets: { none: [] } },
      labels: Object.fromEntries(valuesOf('--label').map(label => label.split('='))),
      mounts: [vol('data', '/data', !from.endsWith(':ro'))],
    }
  }
  const client = { kind: 'helper_container', user: '1000:1000' } as const
  for (const [runId, kind] of [
    [RUN_ID, 'run_infrastructure'],
    ['run-other', 'other_kovo_run'],
  ] as const) {
    const conn = await databaseOf(runId)
    for (const argv of [
      sqliteClientProbeArgv(conn, 'helper_container'),
      sqliteClientArgv(conn, client, 'SELECT 1', 'read'),
      sqliteSessionArgv(conn, client),
    ]) {
      const stack = await closed([web, started(argv)])
      assert.deepEqual(namesOf(stack), ['web'], 'no fork clones a helper')
      assert.deepEqual(
        stack.boundary.map(b => [b.name, b.kind, b.role]),
        [['helper', kind, 'sqlite-helper']],
      )
      assert.deepEqual(bridgePeersOf(stack, []), { peers: [], refused: [] })
    }
    const write = sqliteClientArgv(conn, client, 'DELETE FROM t', 'write')
    await refused('fork_mounts_unattested', /helper.*writes volume:data/, [web, started(write)])
  }
  await assert.rejects(
    discoverKovoLabDbConnections(exec, scopeOf('a b'), t.signal, new Set()),
    /unsafe run id/,
  )
})

test('a writable host path two containers share refuses, nested paths too; the host-minted sentinel does not count', async () => {
  const holding = (name: string, mount: Doc): Spec => ({ name, mounts: [mount] })
  const web = holding('web', bind('/srv/app/', '/app'))
  const detail = /share writable host path bind:\/srv\/app/
  for (const source of ['/srv/app', '/srv/app/cache', '/srv'])
    await refused('fork_mounts_unattested', detail, [web, holding('x', bind(source, '/y', false))])
  assert.deepEqual(namesOf(await closed([web, holding('x', bind('/srv/app2', '/y'))])), ['web'])
  const sentinel = bind('/tmp/run/write', '/kovo/write')
  const own = { kind: 'bind', source: '/tmp/run/write', target: '/kovo/write', readOnly: false }
  const stack = await closed([holding('web', sentinel), holding('x', sentinel)], {
    hostOwnedMounts: [own as CloseStackInput['hostOwnedMounts'][number]],
  })
  assert.deepEqual([namesOf(stack), stack.sources.size], [['web'], 0])
})

test('network namespaces nothing in the stack owns refuse the stack', async () => {
  const web = { name: 'web', nets: { app: [] } }
  const joined = { ...WORKER, mode: `container:${idOf('gone')}` }
  await refused('fork_peers_unattested', /no member of the stack owns/, [WEB, joined])
  const byPath = { name: 'beside', mode: 'ns:/run/netns/web' }
  await refused('fork_peers_unattested', /ns:\/run\/netns\/web/, [web, byPath])
  const elsewhere = { name: 'beside', mode: 'ns:/run/netns/else' }
  assert.deepEqual(namesOf(await closed([web, elsewhere])), ['web'])
  const cycle = [
    { ...WEB, mode: `container:${idOf('worker')}` },
    { ...WORKER, mode: 'container:web' },
  ]
  await refused('fork_peers_unattested', /no member of the stack owns/, cycle)
})

test('a member that is paused or restarting, and a primary that is gone, refuse for now', async () => {
  // Podman answers a paused container `Running: false`.
  const paused = { ...WORKER, state: { Running: false, Paused: true } }
  await refused('s0_freeze_refused', /^s0_quiesce_broken: worker/, [WEB, paused])
  const restarting = { ...WORKER, state: { Running: true, Restarting: true } }
  await refused('fork_peers_unattested', /worker is restarting/, [WEB, restarting])
  await refused('fork_primary_drifted', /web/, [{ ...WEB, state: EXITED }, WORKER])
  const primary = { name: 'web', id: idOf('replaced') }
  await refused('fork_primary_drifted', /web/, [WEB, WORKER], { primary })
})

test('an answer of the engine that settles nothing refuses; an abort rejects', async () => {
  const { RW: _, ...noAccess } = vol('uploads', '/data')
  const unread = { name: 'worker', mounts: [noAccess] }
  await refused('fork_mounts_unattested', /worker: .*has no RW/, [WEB, unread])
  const image = { ...WORKER, mounts: [vol('uploads', '/d'), { Type: 'image', Destination: '/i' }] }
  await refused('fork_mounts_unattested', /image mount at \/i/, [WEB, image])
  const unrelated = { name: 'x', mounts: [{ Type: 'image', Destination: '/i' }] }
  assert.deepEqual(namesOf(await closed([WEB, unrelated])), ['web'])
  const badNets = { ...docOf(WORKER), HostConfig: { NetworkMode: 'app' } }
  for (const Networks of [[], 'app'])
    await refused('fork_peers_unattested', /worker answers no map of networks/, [
      WEB,
      { ...WORKER, raw: { ...badNets, NetworkSettings: { Networks } } },
    ])
  const fault = 'fork_engine_locality_unattested'
  await refused(fault, /silent/, [WEB], {}, { kind: 'unsettled', fault, detail: 'silent' })
  await assert.rejects(close([WEB], { signal: AbortSignal.abort(new Error('stop')) }), /stop/)
})

test('readForkMounts: a subpath comes from HostConfig.Mounts alone and never leaves its volume', () => {
  const read = (Subpath: unknown, Target = '/data') =>
    readForkMounts(
      {
        Mounts: [{ ...vol('v', '/data'), SubPath: 'ignored' }],
        HostConfig: { Mounts: [{ Type: 'volume', Target, VolumeOptions: { Subpath } }] },
      },
      REMOTE,
      [],
    )
  const subpathOf = (...args: Parameters<typeof read>) => {
    const answer = read(...args)
    assert.ok(answer.kind === 'attested', JSON.stringify(answer))
    const [mount] = answer.mounts
    assert.ok(mount?.kind === 'volume')
    assert.equal(sourceKeyOfMount(mount), 'volume:v')
    return mount.subpath
  }
  assert.equal(subpathOf('jobs/in'), 'jobs/in')
  assert.equal(subpathOf('..jobs'), '..jobs')
  for (const whole of [undefined, null, '', '.', './']) assert.equal(subpathOf(whole), null)
  assert.equal(subpathOf('jobs', '/elsewhere'), null)
  for (const bad of ['..', '../x', 'a/../b', 'a/..', '/abs', '/', 7])
    assert.equal(read(bad).kind, 'unattested', String(bad))
})

test('readForkMounts: a missing or non-boolean RW is unattested, and a tmpfs shares no source', () => {
  const read = (mount: Doc) => readForkMounts({ Mounts: [mount] }, REMOTE, [])
  for (const RW of [undefined, null, 'false', 0])
    for (const mount of [vol('v', '/d'), bind('/srv', '/d')])
      assert.equal(read({ ...mount, RW }).kind, 'unattested')
  for (const bad of [{ ...vol('', '/d') }, bind('srv', '/d'), vol('v', 'd'), { RW: true }])
    assert.equal(read(bad).kind, 'unattested')
  assert.equal(readForkMounts({ Mounts: {} }, REMOTE, []).kind, 'unattested')
  const none = { kind: 'attested', mounts: [], unsupported: [] }
  assert.deepEqual(read({ Type: 'tmpfs', Destination: '/t' }), none)
  assert.deepEqual(readForkMounts({ Mounts: null }, REMOTE, []), none)
})

test('readForkMounts: a bind source is resolved on a local engine and only normalized on a remote one', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kstack-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'real'))
  symlinkSync(join(dir, 'real'), join(dir, 'link'))
  const doc = { Mounts: [bind(`${dir}//link/`, '/d/')] }
  const mount = { kind: 'bind', target: '/d', readOnly: false }
  const attested = (canonicalSource: string, locality: string) => ({
    ...{ kind: 'attested', unsupported: [] },
    mounts: [{ ...mount, canonicalSource, locality }],
  })
  const local = attested(join(dir, 'real'), 'local_realpath')
  assert.deepEqual(readForkMounts(doc, LOCAL, []), local)
  const remote = attested(join(dir, 'link'), 'remote_normalized')
  assert.deepEqual(readForkMounts(doc, REMOTE, []), remote)
})
