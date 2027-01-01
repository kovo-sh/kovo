/**
 * `otherContainerMounts` across an engine whose running set changes between `ps` and `inspect`: an unrelated container
 * that was removed (`no such container` / `no such object`) is skipped; one still listed that cannot be inspected, a
 * vanished primary or live DB container, and any other engine rejection (daemon error, timeout, a bare `not found`)
 * keep the result `unattested`. The engine is a scripted `docker` CLI at the `DbPlantExecutor` wire boundary (each
 * `ps` answers the next listed set). `ps` lists stopped containers too: one can start (and serve its socket) any time.
 *
 * `admitIsolatedFork` over the same wire boundary: this run's own fork helpers (all six roles) never refuse a sibling
 * fork, and a `no such volume` is tolerated only for an unprotected container `ps` no longer lists. A volume of another
 * container that lies in memory alone stops no fork; one that can reach the lab's data does, and is named. One question
 * settles every volume of a survey.
 */
import assert from 'node:assert/strict'
import { hostname, tmpdir } from 'node:os'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { otherContainerMounts } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import type { ClonedServerS0 } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { wholeInspect } from './helpers/whole-inspect.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'

const idOf = (name: string): string =>
  name
    .replace(/[^a-f0-9]/g, 'a')
    .padEnd(64, '0')
    .slice(0, 64)
const PRIMARY = { name: 'app-a-db-1', id: idOf('primary') }
const VANISHED = idOf('fade')
const SIBLING = idOf('b1b')
const BROKEN = idOf('dead')
const LIVE_DB = idOf('d0b')
const siblingDoc = {
  Id: SIBLING,
  Name: '/app-b-web-1',
  Mounts: [{ Type: 'volume', Name: 'app-b_data', Destination: '/data', RW: true }],
}
const siblingMounts = [
  {
    containerId: SIBLING,
    containerName: 'app-b-web-1',
    service: null,
    owner: 'unprotected',
    mount: { kind: 'volume', name: 'app-b_data', target: '/data', readOnly: false },
  },
]
const ATTESTED_SIBLING = { kind: 'attested', mounts: siblingMounts, services: 'attested' }

/** A scripted engine: `ps` answers `psSets` in order (the last repeats); `inspect` answers `docs` or throws `fail`. */
function engine(
  psSets: readonly (readonly string[])[],
  docs: ReadonlyMap<string, Record<string, unknown>>,
  fail: (id: string) => string = id => `Error: No such container: ${id}`,
) {
  const calls: (readonly string[])[] = []
  let psAt = 0
  const exec: DbPlantExecutor = {
    run: async argv => {
      assertSandboxRuleArgv([...argv], 'lab')
      calls.push(argv)
      if (argv[0] === 'ps') assert.ok(argv.includes('--all'), 'stopped containers are listed')
      if (argv[0] === 'ps') return `${psSets[Math.min(psAt++, psSets.length - 1)].join('\n')}\n`
      assert.deepEqual(argv.slice(0, 3), ['inspect', '--type', 'container'])
      const ids = argv.slice(3)
      const missing = ids.find(id => !docs.has(id))
      if (missing !== undefined) throw new Error(fail(missing))
      return JSON.stringify(ids.map(id => docs.get(id)))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, calls }
}

/** One mount check; `liveDbs` are the live DB container ids the fork clones (protected beside the primary). */
const run = (exec: DbPlantExecutor, liveDbs: readonly string[] = []) =>
  otherContainerMounts(exec, {
    runId: 'run-a',
    primary: PRIMARY,
    ownForkRoles: new Set(['fork-pg']),
    mountCache: new LabForkMountCache(),
    read: 'cached',
    protectedIds: new Set([PRIMARY.id, ...liveDbs]),
    signal: new AbortController().signal,
  })
const detailOf = (got: Awaited<ReturnType<typeof run>>): string =>
  got.kind === 'unattested' ? got.detail : ''
const psCount = (calls: readonly (readonly string[])[]): number =>
  calls.filter(argv => argv[0] === 'ps' && argv.includes('--all')).length

test('an unrelated container removed between ps and inspect is skipped, the live sibling still attested', async () => {
  const { exec, calls } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  assert.deepEqual(await run(exec), ATTESTED_SIBLING)
  assert.deepEqual(calls.at(-1), ['inspect', '--type', 'container', SIBLING])
})

test('a still-listed container that cannot be inspected stays unattested (fail closed)', async () => {
  const { exec } = engine([[PRIMARY.id, BROKEN]], new Map())
  const got = await run(exec)
  assert.equal(got.kind, 'unattested')
  assert.match(
    got.kind === 'unattested' ? got.detail : '',
    new RegExp(`listed container ${BROKEN}`),
  )
})

test('mid-fallback: a container gone on re-check is skipped; one still listed is unattested', async () => {
  // Listed by the fallback ps, uninspectable, then absent on the confirming ps: skipped.
  const gone = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  assert.deepEqual(await run(gone.exec), ATTESTED_SIBLING)
  // Same, but the confirming ps still lists it: unattested.
  const stuck = engine([[PRIMARY.id, VANISHED, SIBLING]], new Map([[SIBLING, siblingDoc]]))
  assert.equal((await run(stuck.exec)).kind, 'unattested')
})

test('a failing fallback ps is unattested; an unattested sibling mount in the fallback is unattested', async () => {
  let psCalls = 0
  const psFails: DbPlantExecutor = {
    run: async argv => {
      if (argv[0] === 'ps') {
        if (psCalls++ > 0) throw new Error('engine: ps failed')
        return `${PRIMARY.id}\n${VANISHED}\n`
      }
      throw new Error(`Error: No such container: ${VANISHED}`)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  assert.equal((await run(psFails)).kind, 'unattested')
  const npipe = { ...siblingDoc, Mounts: [{ Type: 'npipe', Destination: '/x' }] }
  const { exec } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, npipe]]),
  )
  const got = await run(exec)
  assert.equal(got.kind, 'unattested')
  assert.match(got.kind === 'unattested' ? got.detail : '', /no attested source/)
})

test('an aborted caller still rejects from the fallback', async () => {
  const ac = new AbortController()
  const exec: DbPlantExecutor = {
    run: async argv => {
      if (argv[0] === 'ps') return `${PRIMARY.id}\n${VANISHED}\n`
      ac.abort()
      throw new Error('aborted')
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  await assert.rejects(
    otherContainerMounts(exec, {
      runId: 'run-a',
      primary: PRIMARY,
      ownForkRoles: new Set(['fork-pg']),
      mountCache: new LabForkMountCache(),
      read: 'cached',
      protectedIds: new Set([PRIMARY.id]),
      signal: ac.signal,
    }),
  )
})

test('a Podman `no such object` sibling is skipped like Docker `No such container`', async () => {
  const { exec } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
    id => `Error: no such object: ${id}`,
  )
  assert.deepEqual(await run(exec), ATTESTED_SIBLING)
})

test('a live DB container that vanishes fails closed (unattested), never skipped', async () => {
  // Gone from the fallback ps.
  const dropped = engine(
    [
      [PRIMARY.id, VANISHED, LIVE_DB, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  const got = await run(dropped.exec, [LIVE_DB])
  assert.equal(got.kind, 'unattested')
  assert.match(detailOf(got), new RegExp(`protected container ${LIVE_DB}`))
  // Still listed by the fallback ps, its own inspect answers `no such`, then gone on re-check: still unattested.
  const listed = engine(
    [
      [PRIMARY.id, VANISHED, LIVE_DB, SIBLING],
      [PRIMARY.id, LIVE_DB, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  const vanishedDb = await run(listed.exec, [LIVE_DB])
  assert.equal(vanishedDb.kind, 'unattested')
  assert.match(detailOf(vanishedDb), new RegExp(`container ${LIVE_DB}: Error: No such container`))
  assert.equal(psCount(listed.calls), 2, 'a protected id is never re-checked for a skip')
})

test('the primary vanishing before the fallback ps fails closed (unattested)', async () => {
  const { exec } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [SIBLING, LIVE_DB],
    ],
    new Map([
      [SIBLING, siblingDoc],
      [LIVE_DB, { Id: LIVE_DB, Name: '/app-a-pg-1', Mounts: [] }],
    ]),
  )
  const got = await run(exec, [LIVE_DB])
  assert.equal(got.kind, 'unattested')
  assert.match(detailOf(got), new RegExp(`protected container ${PRIMARY.id}`))
})

test('a daemon error, timeout or bare `not found` on the batch inspect fails closed without a fallback', async () => {
  for (const message of [
    'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?',
    'Error response from daemon: context deadline exceeded',
    'Error: not found',
  ]) {
    const { exec, calls } = engine([[PRIMARY.id, VANISHED, SIBLING]], new Map(), () => message)
    const got = await run(exec)
    assert.equal(got.kind, 'unattested', message)
    assert.equal(detailOf(got), message)
    assert.equal(psCount(calls), 1, `${message}: no per-id fallback`)
  }
})

test('a daemon error on a fallback inspect fails closed even when ps drops the id', async () => {
  let inspects = 0
  const { exec } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
    id => (inspects++ === 0 ? `Error: No such container: ${id}` : 'Error: request timed out'),
  )
  const got = await run(exec)
  assert.equal(got.kind, 'unattested')
  assert.match(
    detailOf(got),
    new RegExp(`container ${VANISHED} and 1 more: Error: request timed out`),
  )
})

const UPLOADS = {
  kind: 'volume',
  name: 'app-a_uploads',
  target: '/uploads',
  readOnly: false,
} as const
const mountpointOf = (name: string): string => `/var/lib/docker/volumes/${name}/_data`
const NO_VOLUME = (name: string): string =>
  `Error response from daemon: get ${name}: no such volume`

/** A frozen live server (`LIVE_DB`) with no mounts of its own spec: the engine's `inspect` still answers its volume. */
const LIVE_SERVER: ClonedServerS0 = {
  volume: 'kovo-lab-pgs0-1',
  layout: 'volume_root',
  digest: sha256OfParts(['kovo-lab-pgs0-1']),
  adapter: PG_ADAPTER,
  spec: {
    live: {
      engine: 'postgres',
      container: 'app-a-pg-1',
      user: 'app',
      database: 'app',
      auth: { kind: 'password_env', password: 'pw' },
    },
    liveId: LIVE_DB,
    image: 'sha256:0',
    port: 5432,
    user: '999:999',
    dataDirectory: '/data',
    dataMount: '/data',
    socketDirs: [],
    mounts: [],
    networks: [],
  },
}

/**
 * The production admission of a fork mounting `app-a_uploads` beside `others`: `ps` lists them until a volume inspect
 * answers from `missing` (volume name to engine stderr), then only those not in `leaves`.
 */
async function admit(input: {
  readonly others: readonly Record<string, unknown>[]
  readonly missing?: Readonly<Record<string, string>>
  /** Volumes that are no plain local one: what the engine says of them beside their name and mountpoint. */
  readonly volumes?: Readonly<Record<string, Record<string, unknown>>>
  readonly leaves?: readonly string[]
  readonly servers?: readonly ClonedServerS0[]
}) {
  let missed = false
  const calls: (readonly string[])[] = []
  const answer = async (argv: readonly string[]): Promise<string> => {
    assertSandboxRuleArgv([...argv], 'lab')
    calls.push(argv)
    const ids = input.others.map(doc => String(doc.Id))
    if (argv[0] === 'ps')
      return [PRIMARY.id, ...ids.filter(id => !missed || !input.leaves?.includes(id))].join('\n')
    if (argv[0] === 'info') return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    const primary = {
      ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, ...ON_NETWORK },
      Mounts: [{ Type: 'volume', Name: UPLOADS.name, Destination: UPLOADS.target, RW: true }],
    }
    if (argv[0] === 'inspect') {
      const isOne = argv.includes('--format')
      const docs = argv
        .slice(isOne ? 5 : 3)
        .map(id => wholeInspect([primary, ...input.others].find(doc => doc.Id === id)))
      return JSON.stringify(isOne ? docs[0] : docs)
    }
    assert.deepEqual(argv.slice(0, 2), ['volume', 'inspect'])
    const names = argv.slice(argv.indexOf('--') + 1)
    const absent = names.flatMap(name => input.missing?.[name] ?? [])
    if (absent.length > 0) {
      missed = true
      throw new Error(absent.join('\n'))
    }
    const plain = (Name: string) => ({ Name, Driver: 'local', Mountpoint: mountpointOf(Name) })
    return names.map(n => JSON.stringify({ ...plain(n), ...input.volumes?.[n] })).join('\n')
  }
  const supervisor = new ContainerSupervisor({
    docker: answer,
    stateDir: tmpdir(),
    ownerPid: process.pid,
  })
  const admission = await admitIsolatedFork(
    hostForkIo({
      docker: answer,
      exec: { run: answer, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      supervisor,
    }),
    {
      runId: 'run-a',
      primary: PRIMARY,
      primaryMounts: [UPLOADS],
      ...{ hostOwnedMounts: [] },
      servers: input.servers ?? [],
      siblings: new Set<string>(),
      externalBridgePeerIds: new Set<string>(),
      mountCache: new LabForkMountCache(),
      signal: AbortSignal.timeout(5_000),
    },
  )
  return { admission, calls }
}
/** On the network of the primary, as a server its fork clones is. */
const ON_NETWORK = { NetworkSettings: { Networks: { 'app-a_default': {} } } }
const ADMITTED = { kind: 'admitted', peers: [] }
const UNATTESTED = { kind: 'unavailable', reason: 'fork_mounts_unattested' }

test("a Kovo container that only reads the primary's volume is no part of its stack; one that writes it refuses", async () => {
  const helper = (labels: Record<string, string>, RW: boolean) => ({
    ...{ Id: SIBLING, Name: '/helper-1', Config: { Labels: labels } },
    Mounts: [{ Type: 'volume', Name: UPLOADS.name, Destination: '/from', RW }],
  })
  const admits = async (labels: Record<string, string>, RW: boolean) =>
    bareRefusal((await admit({ others: [helper(labels, RW)] })).admission)
  const own = { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-a' }
  // A helper copying a live volume, of this run or another, only ever reads it. No label excuses a writer: any may be forged.
  for (const role of [
    'fork',
    'fork-pg',
    'fork-mysql',
    'pg-s0',
    'mysql-s0',
    'attach-proxy',
    'db-tap',
  ])
    for (const run of ['run-a', 'run-b']) {
      const labels = { ...own, 'dev.kovo.run': run, 'dev.kovo.role': role }
      assert.deepEqual(await admits(labels, false), ADMITTED, `${role} of ${run}`)
      assert.deepEqual(await admits(labels, true), UNATTESTED, `${role} of ${run}, writing`)
    }
  // One Kovo did not stamp is a sibling, which this `S_0` holds no copy of.
  const unheld = { kind: 'unavailable', reason: 'fork_peers_unattested' }
  const unstamped: Record<string, string>[] = [
    { 'dev.kovo.run': 'run-a', 'dev.kovo.role': 'fork' },
    {},
  ]
  for (const labels of unstamped)
    for (const RW of [false, true]) assert.deepEqual(await admits(labels, RW), unheld)
})

test('a vanished unprotected container takes its removed volume along: the fork is admitted', async () => {
  for (const stderr of [NO_VOLUME('app-b_data'), 'Error: No such volume: app-b_data']) {
    const { admission, calls } = await admit({
      others: [siblingDoc],
      missing: { 'app-b_data': stderr },
      leaves: [SIBLING],
    })
    assert.deepEqual(admission, ADMITTED)
    // The stack is closed over one listing, the mounts are read over another.
    assert.equal(psCount(calls), 3, 'the vanish is confirmed by a fresh ps')
  }
})

/** The admission is refused as a fault of the moment, its engine error reported. */
async function assertUnattested(
  t: TestContext,
  admitted: () => ReturnType<typeof admit>,
  detail: RegExp,
): Promise<void> {
  const warned: string[] = []
  const warn = t.mock.method(console, 'warn', (line: string) => void warned.push(line))
  assert.deepEqual(bareRefusal((await admitted()).admission), UNATTESTED)
  warn.mock.restore()
  assert.match(warned.join('\n'), detail)
}

test('a missing volume of a still-listed container, or any other volume error, fails closed', async t => {
  const missing = { 'app-b_data': NO_VOLUME('app-b_data') }
  await assertUnattested(t, () => admit({ others: [siblingDoc], missing }), /no such volume/)
  for (const stderr of ['Error: request timed out', 'Error: not found'])
    await assertUnattested(
      t,
      () => admit({ others: [siblingDoc], missing: { 'app-b_data': stderr }, leaves: [SIBLING] }),
      new RegExp(stderr),
    )
})

test('a missing volume of the primary or of a protected live server fails closed, even once ps drops it', async t => {
  const primaryGone = { [UPLOADS.name]: NO_VOLUME(UPLOADS.name) }
  await assertUnattested(
    t,
    () => admit({ others: [siblingDoc], missing: primaryGone, leaves: [SIBLING] }),
    /get app-a_uploads: no such volume/,
  )
  const pgdata = { Type: 'volume', Name: 'app-a_pgdata', Destination: '/data', RW: true }
  const strayDoc = { Id: LIVE_DB, Name: '/app-a-pg-1', Mounts: [pgdata] }
  const liveDoc = { ...strayDoc, ...ON_NETWORK }
  const missing = { 'app-a_pgdata': NO_VOLUME('app-a_pgdata') }
  const gone = { others: [liveDoc], missing, leaves: [LIVE_DB] }
  // Attested through the engine's `inspect` of every other container.
  await assertUnattested(
    t,
    () => admit({ ...gone, servers: [LIVE_SERVER] }),
    /get app-a_pgdata: no such volume/,
  )
  // Attested through the frozen server's own spec.
  const mounts = [
    { kind: 'volume', name: 'app-a_pgdata', target: '/data', readOnly: false },
  ] as const
  const frozen = { ...LIVE_SERVER, spec: { ...LIVE_SERVER.spec, mounts } }
  await assertUnattested(
    t,
    () => admit({ others: [], missing, servers: [frozen] }),
    /get app-a_pgdata: no such volume/,
  )
  // The same container unprotected (no frozen server names it, on no network of the stack) is the tolerated case.
  assert.deepEqual((await admit({ ...gone, others: [strayDoc] })).admission, ADMITTED)
})

/** `lea-cache-1`, a container of no project, with `mounts` as the engine lists them. */
const leaCache = (...mounts: readonly Record<string, unknown>[]) => ({
  ...{ Id: SIBLING, Name: '/lea-cache-1' },
  Mounts: mounts.map(mount => ({ RW: true, ...mount })),
})
const CACHE = { Type: 'volume', Name: 'lea_cache', Destination: '/cache' }
const IN_MEMORY = { Options: { type: 'tmpfs', device: 'tmpfs', o: 'size=64m,uid=1000,mode=0700' } }

test('a volume of another container that is only in memory stops no fork', async t => {
  t.mock.method(console, 'warn', () => undefined)
  for (const Options of [
    IN_MEMORY.Options,
    { type: 'tmpfs', device: 'tmpfs' },
    // Podman lists what it read out of `o` once more.
    { ...IN_MEMORY.Options, SIZE: '64m', UID: '1000' },
    // The kernel never reads the device of a tmpfs that is not bound.
    { type: 'tmpfs', device: '/srv/data', o: 'noexec,nosuid' },
  ]) {
    const { admission } = await admit({
      others: [leaCache(CACHE)],
      volumes: { lea_cache: { Options } },
    })
    assert.deepEqual(admission, ADMITTED, JSON.stringify(Options))
  }
})

test("a container that could write the lab's data stops the fork, and the refusal names it with its mount", async t => {
  t.mock.method(console, 'warn', () => undefined)
  const data = mountpointOf(UPLOADS.name)
  const bind = (Source: string) => ({ Type: 'bind', Source, Destination: '/peek' })
  const refusalOf = async (
    other: ReturnType<typeof leaCache>,
    volumes: Readonly<Record<string, Record<string, unknown>>>,
  ) => {
    const { admission } = await admit({ others: [other], volumes })
    assert.ok(admission.kind === 'unavailable', JSON.stringify([other, volumes]))
    return admission
  }
  const optioned = (Options: Record<string, unknown>) => ({ lea_cache: { Options } })
  const bound = (device: string) => optioned({ type: 'none', o: 'bind', device })
  // The same data: at, above and below it, and beside a harmless volume in memory.
  for (const [mounts, volumes] of [
    ...[data, `${data}/sub`, '/var/lib/docker/volumes'].map(at => [[CACHE], bound(at)] as const),
    ...[data, `${data}/sub`, '/var/lib/docker/volumes'].map(at => [[bind(at)], {}] as const),
    [[CACHE], optioned({ type: 'tmpfs', o: 'size=1m,bind', device: data })],
    [[CACHE, bind(data)], { lea_cache: IN_MEMORY }],
  ] as const) {
    const refused = await refusalOf(leaCache(...mounts), volumes)
    assert.equal(refused.reason, 'fork_mounts_unattested')
    assert.match(refused.detail, /shares a socket dir or a writable mount/)
  }
  // The same volume makes the container a member of the stack, of which this `S_0` holds no copy.
  const member = await refusalOf(leaCache({ ...CACHE, Name: UPLOADS.name }), {})
  assert.deepEqual(member, {
    ...{ kind: 'unavailable', reason: 'fork_peers_unattested' },
    detail: 'S_0 holds no copy of lea-cache-1',
  })
  // Where the data lies nobody can say.
  const named = /container lea-cache-1 holds volume lea_cache at \/cache, which has no attestable/
  for (const volume of [
    { Driver: 'rexray' },
    { ...IN_MEMORY, Driver: 'rexray' },
    { Options: { type: 'nfs', o: 'addr=10.0.0.1', device: ':/x' } },
    { Options: { type: 'overlay', o: 'lowerdir=/a,upperdir=/b', device: 'overlay' } },
    // A disk with flags a tmpfs takes too.
    { Options: { type: 'ext4', o: 'rw,noatime', device: '/dev/sdb1' } },
    // The kernel binds the device, whatever the type says.
    { Options: { type: 'tmpfs', o: 'rbind', device: data } },
    { Options: { type: 'tmpfs', o: 'size=1m,unheard-of', device: 'tmpfs' } },
    { Options: { type: 'tmpfs', device: 'tmpfs', unheard: 'of' } },
  ]) {
    const refused = await refusalOf(leaCache(CACHE), { lea_cache: volume })
    assert.equal(refused.reason, 'fork_mounts_unattested')
    assert.match(refused.detail, named, JSON.stringify(volume))
  }
  const two = leaCache({ ...CACHE, Name: 'lea_mem', Destination: '/mem' }, CACHE)
  const both = await refusalOf(two, { lea_mem: IN_MEMORY, lea_cache: { Driver: 'rexray' } })
  assert.match(both.detail, named)
})

test('one question answers every volume of a survey; one that is gone is asked for alone', async t => {
  t.mock.method(console, 'warn', () => undefined)
  const id = (at: number): string => at.toString(16).padStart(64, 'c')
  const others = Array.from({ length: 100 }, (_, at) => ({
    ...{ Id: id(at), Name: `/other-${at}` },
    Mounts: [0, 1].map(nth => ({
      ...{ Type: 'volume', Name: `v-${2 * at + nth}-data`, Destination: `/d${nth}`, RW: true },
    })),
  }))
  const asked = ({ calls }: Awaited<ReturnType<typeof admit>>) =>
    calls.filter(argv => argv[0] === 'volume').map(argv => argv.slice(argv.indexOf('--') + 1))
  const whole = await admit({ others })
  assert.deepEqual(whole.admission, ADMITTED)
  const [names = [], ...more] = asked(whole)
  assert.deepEqual([names.length, new Set(names).size, more.length], [201, 201, 0])
  t.diagnostic(`100 containers, 200 volumes: ${whole.calls.length} calls to the engine`)

  const gone = 'v-7-data'
  const missing = { [gone]: NO_VOLUME(gone) }
  const vanished = await admit({ others, missing, leaves: [id(3)] })
  assert.deepEqual(vanished.admission, ADMITTED)
  assert.deepEqual(
    asked(vanished).map(batch => batch.length),
    [201, 200, 1],
  )
  const held = await admit({ others, missing })
  assert.deepEqual(bareRefusal(held.admission), UNATTESTED)
})
