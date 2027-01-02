/**
 * What a frozen stack copies of its members' mounts, and as whom (`lab-fork-stack-mounts.ts`):
 *
 *   - planned over stacks the real `closeStack` closes (the engine CLI is scripted): one copy per whole volume, whatever
 *     subpaths its holders mount; root reads a volume only when every holder ran as uid 0; two non-root uids refuse;
 *   - carried out on a real engine: who owns each copy, and that an entry a non-root container was denied live is never read
 *     for it. These cases run only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS them; every
 *     container is `--cap-drop ALL`, `no-new-privileges`, on no network (SANDBOX-RULE).
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type {
  ClosedStack,
  ForkVolumeName,
  LiveContainerId,
  SourceKey,
} from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import {
  copyStackSource,
  planStackMounts,
  stackMountValue,
} from '../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import type { LiveUser, StackMountPlan } from '../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

type Doc = Record<string, unknown>
interface MountSpec {
  readonly listed: Doc
  readonly requested?: Doc
}
interface Spec {
  readonly name: string
  /** `uid:gid` its processes run as. */
  readonly user: string
  readonly mounts?: readonly MountSpec[]
  readonly stopped?: true
  readonly server?: true
}

const vol = (Name: string, Destination: string, over: { ro?: true; subpath?: string } = {}) => ({
  listed: { Type: 'volume', Name, Destination, RW: over.ro !== true },
  requested: { Type: 'volume', Target: Destination, VolumeOptions: { Subpath: over.subpath } },
})
const bind = (Source: string, Destination: string, RW: boolean): MountSpec => ({
  listed: { Type: 'bind', Source, Destination, RW },
})

const docOf = ({ name, mounts = [], stopped }: Spec) => ({
  Id: idOf(name),
  Name: `/${name}`,
  State: {
    ...{ Running: stopped !== true, Paused: false, Restarting: false, Pid: 4242 },
    ...{ StartedAt: 't1', FinishedAt: 't2' },
  },
  Config: { Hostname: name, Domainname: '', Labels: {} },
  HostConfig: {
    NetworkMode: 'app',
    Mounts: mounts.flatMap(({ requested }) => (requested === undefined ? [] : [requested])),
  },
  Mounts: mounts.map(({ listed }) => listed),
  NetworkSettings: { Networks: { app: { NetworkID: idOf('app'), Aliases: [name] } } },
})

/** The stack around the first of `specs`, closed by the real walk. */
async function closed(specs: readonly Spec[]): Promise<ClosedStack> {
  const docs = new Map(specs.map(spec => [idOf(spec.name), docOf(spec)]))
  const run = async (argv: readonly string[]): Promise<string> =>
    argv[0] === 'ps'
      ? [...docs.keys()].join('\n')
      : JSON.stringify(argv.slice(3).map(id => docs.get(id)))
  const name = specs[0]?.name ?? ''
  const closure = await closeStack(
    { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    {
      ...{ runId: 'run-mounts', primary: { name, id: idOf(name) }, hostOwnedMounts: [] },
      serverIds: new Set(specs.flatMap(spec => (spec.server ? [idOf(spec.name)] : []))),
      externalBridgePeerIds: new Set<string>(),
      mountCache: { locality: async () => ({ kind: 'remote', detail: 'another host' }) },
      signal: AbortSignal.timeout(5_000),
    },
  )
  assert.ok(closure.kind === 'closed', JSON.stringify(closure))
  return closure.stack
}

const PLAIN = { Driver: 'local', Mountpoint: '/var/lib/engine/v', Options: null }

/** The plan for `specs`, every volume a plain local one but those `volumes` describes. */
async function planOf(
  specs: readonly Spec[],
  volumes: Readonly<Record<string, Doc>> = {},
): Promise<StackMountPlan> {
  const run = async (argv: readonly string[]): Promise<string> => {
    assert.deepEqual(argv.slice(0, 2), ['volume', 'inspect'])
    return JSON.stringify(volumes[argv.at(-1) ?? ''] ?? PLAIN)
  }
  const users = new Map(
    specs.flatMap(({ name, user, server, stopped }): [LiveContainerId, LiveUser][] => {
      const [uid = 0, gid = 0] = user.split(':').map(Number)
      return server || stopped ? [] : [[idOf(name) as LiveContainerId, { uid, gid }]]
    }),
  )
  return planStackMounts(
    { run },
    { stack: await closed(specs), users, signal: AbortSignal.timeout(5_000) },
  )
}

async function planned(...args: Parameters<typeof planOf>) {
  const plan = await planOf(...args)
  assert.ok(plan.kind === 'planned', JSON.stringify(plan))
  return {
    ...plan,
    source: (key: string) => plan.sources.get(key as SourceKey) ?? assert.fail(`no ${key}`),
    userOf: (name: string) => plan.cloneUsers.get(idOf(name) as LiveContainerId),
  }
}
async function refusedPlan(reason: string, detail: RegExp, ...args: Parameters<typeof planOf>) {
  const plan = await planOf(...args)
  assert.ok(plan.kind === 'refused', 'the stack was planned')
  assert.equal(plan.reason, reason)
  assert.match(plan.detail, detail)
}

const web = (user: string, ...mounts: MountSpec[]): Spec => ({ name: 'web', user, mounts })
const worker = (user: string, ...mounts: MountSpec[]): Spec => ({ name: 'worker', user, mounts })
const UPLOADS = vol('uploads', '/uploads')

describe('who owns a copied volume', () => {
  for (const [users, ownerUser, allHoldersRoot, ownerAudit] of [
    [['0:0', '0:0'], '65532:65532', true, 'none'],
    [['1000:1000', '1000:1000'], '1000:1000', false, 'every_entry'],
    [['1000:0', '1000:0'], '1000:65532', false, 'every_entry'],
    [['0:0', '1000:1000'], '1000:1000', false, 'every_entry'],
    [['1000:1000', '0:0'], '1000:1000', false, 'every_entry'],
  ] as const)
    test(`${users.join(' + ')} -> ${ownerUser}`, async () => {
      const plan = await planned([web(users[0], UPLOADS), worker(users[1], UPLOADS)])
      const { kind, ...source } = plan.source('volume:uploads')
      assert.equal(kind, 'copied_volume')
      assert.partialDeepStrictEqual(source, {
        ...{ liveVolume: 'uploads', ownerUser, allHoldersRoot, ownerAudit },
      })
      assert.deepEqual([plan.userOf('web'), plan.userOf('worker')], [ownerUser, ownerUser])
    })

  test('two non-root uids refuse, directly or through a root container between them', async () => {
    const uids = /web \(uid 1000\), worker \(uid 1001\)/
    const direct = [web('1000:1000', UPLOADS), worker('1001:1001', UPLOADS)]
    await refusedPlan('sibling_multi_uid', uids, direct)
    const other = vol('other', '/other')
    const chain = [
      web('1000:1000', UPLOADS),
      worker('0:0', UPLOADS, other),
      { name: 'cron', user: '1001:1001', mounts: [other] },
    ]
    await refusedPlan('sibling_multi_uid', /volume:other/, chain)
  })

  test("a root container takes its neighbour's uid; the volume it holds alone is still an all-root one", async () => {
    const own = vol('own', '/own')
    const plan = await planned([
      web('0:0', own),
      worker('0:0', own, UPLOADS),
      {
        ...{ name: 'cron', user: '1000:1000', mounts: [UPLOADS] },
      },
    ])
    for (const name of ['web', 'worker', 'cron']) assert.equal(plan.userOf(name), '1000:1000')
    assert.partialDeepStrictEqual(plan.source('volume:own'), {
      ...{ ownerUser: '1000:1000', allHoldersRoot: true },
    })
    assert.partialDeepStrictEqual(plan.source('volume:uploads'), { allHoldersRoot: false })
  })

  test("the app's own volume needs no owner audit; a server and a stopped container are no holders", async () => {
    const plan = await planned([
      web('1000:1000', UPLOADS),
      { name: 'db', user: '999:999', mounts: [vol('pgdata', '/pg')], server: true },
      { name: 'migrate', user: '0:0', mounts: [UPLOADS], stopped: true },
      { name: 'idle', user: '0:0' },
    ])
    assert.deepEqual([...plan.sources.keys()], ['volume:uploads'])
    assert.partialDeepStrictEqual(plan.source('volume:uploads'), {
      ...{ ownerUser: '1000:1000', allHoldersRoot: false, ownerAudit: 'none' },
    })
    assert.equal(plan.userOf('idle'), '65532:65532')
    assert.equal(plan.userOf('db'), undefined)
  })
})

describe('what is copied', () => {
  test('one copy per whole volume, mounted by each holder at its own subpath', async () => {
    const jobs = vol('uploads', '/in', { subpath: 'jobs/' })
    const done = vol('uploads', '/done', { subpath: 'done', ro: true })
    const specs = [web('1000:1000', UPLOADS), worker('1000:1000', jobs, done)]
    const plan = await planned(specs)
    assert.deepEqual([...plan.sources.keys()], ['volume:uploads'])
    const copy = { kind: 'fork_copy', volume: 'fork-1' as ForkVolumeName } as const
    const { members } = await closed(specs)
    assert.deepEqual(
      members.flatMap(({ mounts }) => mounts.map(mount => stackMountValue(copy, mount))),
      [
        'type=volume,source=fork-1,target=/uploads,volume-subpath=kovo-clone',
        'type=volume,source=fork-1,target=/in,volume-subpath=kovo-clone/jobs',
        'type=volume,source=fork-1,target=/done,volume-subpath=kovo-clone/done,readonly',
      ],
    )
    const forged = vol('uploads', '/in', { subpath: 'jobs,source=other' })
    await refusedPlan('sibling_mount_unsupported', /no clone can name/, [web('0:0', forged)])
  })

  test('a volume nothing writes stays live and read-only; one a stopped container writes is copied', async () => {
    const keys = vol('keys', '/keys', { ro: true, subpath: 'tls' })
    const specs = [web('1000:1000', keys), worker('1001:1001', keys)]
    const live = (await planned(specs)).source('volume:keys')
    assert.ok(live.kind === 'writer_free_ro')
    const [mount] = (await closed(specs)).members[0]?.mounts ?? []
    assert.ok(mount)
    assert.equal(
      stackMountValue(live, mount),
      'type=volume,source=keys,target=/keys,volume-subpath=tls,readonly',
    )
    const init: Spec = { name: 'init', user: '0:0', mounts: [vol('keys', '/k')], stopped: true }
    const copied = (await planned([web('1000:1000', keys), worker('0:0', keys), init])).source(
      'volume:keys',
    )
    assert.partialDeepStrictEqual(copied, {
      ...{ kind: 'copied_volume', ownerUser: '1000:1000', ownerAudit: 'none' },
    })
    // Under another group, the copy's one owner could open what this reader was denied.
    const groups = await planned([web('1000:1000', keys), worker('1000:2000', keys), init])
    assert.partialDeepStrictEqual(groups.source('volume:keys'), { ownerAudit: 'every_entry' })
  })

  test('host paths: read-only ones are copied, a writable one is only ever the app alone', async () => {
    const conf = bind('/srv/conf', '/conf', false)
    const plan = await planned([web('1000:1000', conf), worker('1000:1000', conf)])
    assert.partialDeepStrictEqual(plan.source('bind:/srv/conf'), {
      ...{ kind: 'copied_bind', canonicalSource: '/srv/conf', ownerUser: '1000:1000' },
    })
    // Read by two users, it is copied as neither: only what everyone may read.
    const shared = await planned([web('1000:1000', conf), worker('1001:1001', conf)])
    assert.partialDeepStrictEqual(shared.source('bind:/srv/conf'), { ownerUser: '65532:65532' })

    const state = bind('/srv/state', '/state', true)
    await planned([web('1000:1000', state)])
    const siblings = [web('1000:1000'), worker('1000:1000', state)]
    await refusedPlan('sibling_host_bind_unquiesced', /binds host path \/srv\/state/, siblings)
    const socket = web('0:0', bind('/var/run/docker.sock', '/engine.sock', false))
    await refusedPlan('sibling_host_bind_unquiesced', /engine socket/, [socket])
  })

  test('a volume backed by a host path or another driver is refused for a sibling', async () => {
    const specs = [web('1000:1000'), worker('1000:1000', UPLOADS)]
    const device = { ...PLAIN, Options: { type: 'none', o: 'bind', device: '/srv/up' } }
    await refusedPlan('sibling_host_bind_unquiesced', /is a host path/, specs, { uploads: device })
    const remote = { Driver: 'nfs' }
    await refusedPlan('sibling_mount_unsupported', /not a local volume/, specs, { uploads: remote })
    const memory = { ...PLAIN, Options: { type: 'tmpfs', device: 'tmpfs' } }
    await refusedPlan('sibling_mount_unsupported', /not a local volume/, specs, { uploads: memory })
    // The app's own is planned as a copy, whatever lies behind it.
    const alone = await planOf([web('1000:1000', UPLOADS)], { uploads: memory })
    assert.ok(alone.kind === 'planned')
    assert.deepEqual(
      [...alone.sources.values()].map(({ kind }) => kind),
      ['copied_volume'],
    )
  })
})

// ---- On a real engine ----

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const IMAGE = 'node:24-bookworm-slim'
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
const execFileAsync = promisify(execFile)

const engineCli: DockerRunner = async (args, signal) => {
  try {
    return (await execFileAsync('docker', [...args], { signal })).stdout
  } catch (err) {
    const { code, stderr } = err as { readonly code?: unknown; readonly stderr?: string }
    if (typeof code !== 'number') throw err
    throw new EngineArgvExitError(`docker ${args[0]}: ${stderr}`, code, (stderr ?? '').trim())
  }
}

const HARDENED = [
  ...['run', '--rm', '--pull=never', '--network', 'none', '--cap-drop', 'ALL'],
  ...['--security-opt', 'no-new-privileges'],
]
const inVolume = async (mount: string, user: string, script: string, flags: string[] = []) =>
  (
    await engineCli([
      ...[...HARDENED, ...flags, '--user', user, '--mount', mount],
      ...[IMAGE, 'sh', '-c', script],
    ])
  ).trim()

/** A volume `seed` filled as root, planned for holders of `users` and copied. */
async function copyFor(t: TestContext, seed: string, specsOf: (volume: string) => readonly Spec[]) {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'stack-mounts-'))
  const runId = `run-stack-${randomBytes(4).toString('hex')}`
  const volume = `${runId}-live`
  const held: AttachForkVolumeClone[] = []
  t.after(async () => {
    const names = [volume, ...held.map(clone => clone.volume.volumeName)]
    await engineCli(['volume', 'rm', '--force', ...names])
    rmSync(stateDir, { recursive: true, force: true })
  })
  await engineCli(['volume', 'create', ...strangerOwned, volume])
  const asRoot = ['--cap-add', 'CHOWN', '--cap-add', 'FOWNER', '--cap-add', 'DAC_OVERRIDE']
  await inVolume(`type=volume,source=${volume},target=/v`, '0:0', `cd /v && ${seed}`, asRoot)
  const plan = await planned(specsOf(volume))
  const source = plan.source(`volume:${volume}`)
  assert.ok(source.kind === 'copied_volume')
  const seen: string[][] = []
  const docker: DockerRunner = async (args, signal) => {
    assertSandboxRuleArgv(args, 'lab')
    seen.push([...args])
    return engineCli(args, signal)
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, env: {} })
  const signal = AbortSignal.timeout(60_000)
  const input = { runId, helperImage: IMAGE, signal }
  const copy = await copyStackSource({ docker, supervisor }, input, source, held)
  const left = await engineCli(['ps', '-aq', '--filter', `label=dev.kovo.run=${runId}`])
  assert.equal(left.trim(), '', 'no helper outlives its copy')
  assert.ok(!seen.some(args => args.includes('0:0')), 'only the tar stream ever reads as root')
  return {
    copy,
    /** Run `script` over the copy, mounted at `/c`, as its owner. */
    read: (script: string) => {
      assert.ok(copy.kind === 'copied', JSON.stringify(copy))
      const mount = `type=volume,source=${copy.s0Volume},target=/c,volume-subpath=kovo-clone`
      return inVolume(mount, source.ownerUser, script)
    },
    refusal: (detail: RegExp) => {
      assert.ok(copy.kind === 'refused', JSON.stringify(copy))
      assert.equal(copy.reason, 'sibling_multi_uid')
      assert.match(copy.detail, detail)
    },
  }
}

const SECRET = 'mkdir keys && printf secret > keys/key && chmod 600 keys/key && chmod 700 keys'

describe('on a real engine', { skip, concurrency: true, timeout: 120_000 }, () => {
  const pair = (a: string, b: string) => (volume: string) => [
    web(a, vol(volume, '/v')),
    worker(b, vol(volume, '/in', { subpath: 'keys' })),
  ]

  test("root + root: root's 0600 entries are copied, and are the unprivileged clone's", async t => {
    const { read } = await copyFor(t, SECRET, pair('0:0', '0:0'))
    assert.equal(
      await read("cat /c/keys/key; stat -c ' %u:%g %a' /c/keys/key"),
      'secret 65532:65532 600',
    )
  })

  test('1000 + 1000: copied as that user', async t => {
    const seed = `${SECRET} && chown -R 1000:1000 .`
    const { read } = await copyFor(t, seed, pair('1000:1000', '1000:1000'))
    assert.equal(
      await read("cat /c/keys/key; stat -c ' %u:%g %a' /c/keys/key"),
      'secret 1000:1000 600',
    )
  })

  test('root + 1000: refused for one 0600 file of root, copied when 1000 owns every entry', async t => {
    const owned = 'printf ok > own && chown -R 1000:1000 .'
    const mixed = await copyFor(t, `${owned} && ${SECRET}`, pair('0:0', '1000:1000'))
    mixed.refusal(/uid 0 owns \/keys/)
    const clean = await copyFor(t, owned, pair('0:0', '1000:1000'))
    assert.equal(await clean.read('cat /c/own'), 'ok')
  })

  test("a non-root reader's denied 0600 file stays denied: nothing reads it as root", async t => {
    const readers = (volume: string) => [
      web('1000:1000', vol(volume, '/v', { ro: true })),
      { name: 'init', user: '0:0', mounts: [vol(volume, '/v')], stopped: true } as const,
    ]
    const secret = 'printf secret > key && chmod 600 key'
    ;(await copyFor(t, secret, readers)).refusal(/holds an entry 1000:1000 may not read/)
    const { read } = await copyFor(t, 'printf open > key && chmod 644 key', readers)
    assert.equal(await read('cat /c/key'), 'open')
    const alone = await copyFor(t, secret, volume => [web('1000:1000', vol(volume, '/v'))])
    alone.refusal(/holds an entry 1000:1000 may not read/)
  })

  test('the owner audit answers a directory it may not look into, and never crashes on it', async t => {
    for (const mode of ['000', '600']) {
      const seed = `mkdir shut && touch shut/in && chown -R 1000:1000 . && chmod ${mode} shut`
      const shut = await copyFor(t, seed, pair('1000:1000', '1000:1000'))
      shut.refusal(/uid 1000, which may not look into \/shut/)
    }
  })
})
