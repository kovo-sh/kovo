/**
 * `app-a` (one user), its `cache` and its `worker` (another) mount one secrets volume `readonly`, filled by an init container
 * that is gone. Each may open its own files there and no other's. A cold fork mounts the live volume; the pod of a VM
 * template holds one copy for each user, with what that user may open and nothing else.
 *
 *   (1) the program that picks one user's part, run on a local tree with a `tar` that prints the names it is given;
 *   (2) the pod, on a scripted guest engine: who mounts which copy, and what is told of the rest;
 *   (3) with `KOVO_REQUIRE_DOCKER_TESTS=1`, the pod's very commands on a real engine, over files of real uids.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { OpaqueSiblingS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { snapshotPodOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { SourceKey } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { userSliceReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kovoOwned } from './helpers/owner-labels.ts'

const exec = promisify(execFile)
const RELAY = 'node:24-bookworm-slim'
const VOLUME = 'app-a_secrets'
const PLAIN = { Driver: 'local', Mountpoint: '/engine/volumes/v/_data', Options: null }

const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((word, at) => (argv[at - 1] === flag ? [word] : []))

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kro-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function executable(path: string, script: string): void {
  writeFileSync(path, script)
  chmodSync(path, 0o755)
}

/** The argv of the reader of `VOLUME` for `user`, on an engine that describes the volume as `described`. */
const readerOf = (user: string, roots: readonly (string | null)[], described: object = PLAIN) =>
  userSliceReaderArgv(
    async argv => {
      assertSandboxRuleArgv(argv, 'lab')
      return JSON.stringify(described)
    },
    { volume: VOLUME, user, roots: new Set(roots) },
    { image: RELAY, name: 'kovo-lab-volread-1', labels: ['--label', 'dev.kovo.lab=1'] },
    AbortSignal.timeout(5_000),
  )

// ---- (1) one user's part ----

describe('the part of a volume one user may open', () => {
  const [UID, GID] = [process.getuid?.() ?? 0, process.getgid?.() ?? 0]
  const OWNER = `${UID}:${GID}`
  const MEMBER = `${UID + 1}:${GID}`
  const STRANGER = `${UID + 1}:${GID + 1}`

  /** Everything here is this process's own: the users differ in which class of the mode bits they fall into. */
  function tree(t: TestContext): string {
    const dir = scratch(t)
    const root = join(dir, 'kovo-clone')
    for (const path of ['', 'pass', 'shut', 'shut/open', 'list']) {
      mkdirSync(join(root, path))
      chmodSync(join(root, path), 0o755)
    }
    const files: Readonly<Record<string, number>> = {
      ...{ 'of-owner': 0o400, 'of-group': 0o040, 'of-others': 0o004, 'of-nobody': 0 },
      ...{ 'pass/key': 0o444, 'shut/key': 0o444, 'shut/open/key': 0o444, 'list/key': 0o444 },
      'two\nlines': 0,
    }
    for (const [path, mode] of Object.entries(files)) {
      writeFileSync(join(root, path), path)
      chmodSync(join(root, path), mode)
    }
    symlinkSync('/nowhere', join(root, 'link'))
    symlinkSync('pass', join(root, 'current'))
    chmodSync(join(root, 'pass'), 0o711)
    chmodSync(join(root, 'shut'), 0o700)
    chmodSync(join(root, 'list'), 0o744)
    executable(join(dir, 'tar'), '#!/bin/sh\necho "$*" > "${0%/*}/tar-argv"\nexec cat\n')
    return dir
  }

  /** Runs the program out of the container's own argv, over `dir` in place of the reader's directory. */
  async function pick(dir: string, user: string, ...roots: (string | null)[]) {
    const argv = await readerOf(user, roots.length === 0 ? [null] : roots)
    const plan = { ...(JSON.parse(argv.at(-1) ?? '') as object), dir }
    const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH ?? ''}` }
    const args = ['-e', argv.at(-2) ?? '', JSON.stringify(plan)]
    const { stdout, stderr } = await exec(process.execPath, args, { env })
    return { kept: stdout.split('\0').filter(Boolean).sort(), leftOut: stderr.trim().split('\n') }
  }
  const always = ['', '/current', '/link', '/list', '/pass', '/pass/key', '/shut']
  const names = (...own: string[]): string[] =>
    [...always, ...own].map(name => `kovo-clone${name}`).sort()

  test('the mode bits of its own class decide, and each entry left out is one line', async t => {
    const dir = tree(t)
    const owner = await pick(dir, OWNER)
    assert.deepEqual(
      owner.kept,
      names('/of-owner', '/list/key', '/shut/key', '/shut/open', '/shut/open/key'),
      "the owner is not let in by the group's bits or the others'",
    )
    assert.equal(owner.leftOut.length, 4)
    const member = await pick(dir, MEMBER)
    assert.deepEqual(member.kept, names('/of-group'))
    const stranger = await pick(dir, STRANGER)
    assert.deepEqual(stranger.kept, names('/of-others'))
    assert.deepEqual(stranger.leftOut.sort(), [
      'left out "kovo-clone/list/": not entered',
      'left out "kovo-clone/of-group": not readable',
      'left out "kovo-clone/of-nobody": not readable',
      'left out "kovo-clone/of-owner": not readable',
      'left out "kovo-clone/shut/": not entered',
      'left out "kovo-clone/two\\nlines": not readable',
    ])
    assert.equal(
      readFileSync(join(dir, 'tar-argv'), 'utf8').trim(),
      `-C ${dir} --no-recursion --null -T - -cf -`,
    )
  })

  test('a subpath is where its mount starts, whatever the directories above it deny', async t => {
    const dir = tree(t)
    const { kept } = await pick(dir, STRANGER, 'shut/open')
    assert.deepEqual(kept, ['kovo-clone/shut/open', 'kovo-clone/shut/open/key'])
    const both = await pick(dir, OWNER, 'shut/open', null, 'pass')
    assert.deepEqual(both.kept, (await pick(dir, OWNER)).kept, 'each entry once')
  })

  test('mounts that one copy could not keep apart, and a subpath it cannot follow, are refused', async t => {
    const dir = tree(t)
    await assert.rejects(pick(dir, STRANGER, null, 'shut/open'), /opens what one above it may not/)
    await assert.rejects(pick(dir, OWNER, 'current'), /through the symlink/)
    await assert.rejects(pick(dir, OWNER, 'missing'), /ENOENT/)
    await assert.rejects(pick(dir, OWNER, '../x'), /leaves its volume/)
  })
})

test('only a plain local volume is read as root, in the one shape the sandbox rule admits', async () => {
  const argv = await readerOf('1000:1000', [null])
  assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
  assert.deepEqual(flagValues(argv, '--user'), ['0:0'])
  assert.deepEqual(flagValues(argv, '--cap-add'), ['DAC_READ_SEARCH'])
  assert.deepEqual(flagValues(argv, '--mount'), [
    `type=volume,source=${VOLUME},target=/kovo-from/kovo-clone,readonly`,
  ])
  const bound = { type: 'none', o: 'bind', device: '/srv/secrets' }
  for (const described of [
    { ...PLAIN, Options: bound },
    { ...PLAIN, Options: { type: 'nfs', device: ':/export' } },
    { ...PLAIN, Options: { type: 'tmpfs', device: 'tmpfs' } },
    { ...PLAIN, Driver: 'some-plugin' },
  ])
    await assert.rejects(readerOf('1000:1000', [null], described), /never read as root/)
  await assert.rejects(readerOf('node', [null]), /numeric uid:gid/)
})

// ---- (2) the pod ----

const UNLIMITED = { kind: 'unlimited' } as const
const KEY = `volume:${VOLUME}` as SourceKey
const mountOf = (subpath: string | null) =>
  ({ kind: 'volume', name: VOLUME, subpath, target: '/secrets', readOnly: true }) as const

const sibling = (name: string, user: string, subpath: string | null): OpaqueSiblingS0 => ({
  ...{ live: { id: name, name }, image: `${name}:1`, user },
  launch: {
    ...{ env: {}, entrypoint: { kind: 'none' }, cmd: [], workdir: '', tmpfs: [] },
    quotas: { memoryBytes: UNLIMITED, cpus: UNLIMITED, pids: UNLIMITED },
  },
  ...{ netnsOwner: { kind: 'primary' }, inheritedLabels: [], mounts: [mountOf(subpath)] },
  readiness: { kind: 'process_up' },
  volatility: { kind: 'on_disk' },
})

/** One copy of the volume into the guest, as the pod made it. */
interface Slice {
  readonly reader: string[]
  readonly writer: string[]
  readonly seeding: string[]
}

/** Starts the pod of an app of `appUser` beside `siblings`, all over the volume, where every reader leaves two entries out. */
async function podOf(t: TestContext, appUser: string, siblings: readonly OpaqueSiblingS0[]) {
  const dir = scratch(t)
  // Both ends of a stream are a CLI on `PATH`: each notes its argv in a file of its own.
  const shim = `#!/bin/sh
printf '%s\\0' "$@" > '${dir}/stream.'$$
case "$*" in *DAC_READ_SEARCH*) printf 'left out a\\nleft out b\\n' >&2;; esac
exec cat > /dev/null
`
  executable(join(dir, 'docker'), shim)
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH ?? ''}` }
  const calls: string[][] = []
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    if (argv[0] === 'volume' && argv[1] === 'inspect') return JSON.stringify(PLAIN)
    if (argv[0] !== 'inspect') return ''
    if (argv.includes('{{.State.Status}}')) return 'running'
    if (argv.some(word => word.startsWith('[{{json .State.Pid}}'))) {
      const run = calls.find(a => a[0] === 'run' && a.includes(argv.at(-1) ?? '')) ?? []
      return JSON.stringify([
        42,
        { [flagValues(run, '--network')[0] ?? '']: { IPAddress: '10.220.0.9' } },
      ])
    }
    return JSON.stringify({ Status: 'running', ExitCode: 0 })
  }
  const io = hostForkIo({
    ...{
      docker,
      exec: {
        run: argv => docker([...argv]),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
    },
    supervisor: new ContainerSupervisor({ docker, stateDir: dir, ownerPid: process.pid }),
  })
  const { origin } = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const ref = { id: 'a'.repeat(64), name: 'app-a' }
  const live = { kind: 'volume', name: VOLUME, target: '/secrets', readOnly: true }
  const candidate = {
    ...{ runId: 'run-ro', io, env, relayImage: RELAY, peers: [], sentinelSpec: undefined },
    s0: {
      ...{ servers: [], observers: [], siblings, appNetworks: ['net-app-a'] },
      sources: new Map([[KEY, { kind: 'writer_free_ro', key: KEY, liveVolume: VOLUME }]]),
      app: { id: ref.id, user: appUser, rootfs: { kind: 'own_image' }, mounts: [mountOf(null)] },
    },
    target: {
      ...{ image: 'app:1', mounts: [live], primary: ref },
      ...{ internalPort: 3000, healthPath: '/', healthTimeoutMs: 4_000 },
      originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
      runArgs: (run: {
        containerName: string
        isolation: { network: string }
        ownMounts: readonly { value: string }[]
      }) => [
        ...['run', '--detach', ...kovoOwned, '--name', run.containerName],
        ...['--network', run.isolation.network, '--user', appUser, '--cap-drop', 'ALL'],
        ...['--security-opt', 'no-new-privileges', '--log-driver', 'none'],
        ...run.ownMounts.flatMap(({ value }) => ['--mount', value]),
        'app:1',
      ],
    },
  } as unknown as SnapshotCandidate
  const guestEngine = {
    ...{ docker, endpoint: { kind: 'guest' }, env, appOrigin: origin },
    routeApp: async () => undefined,
  } as unknown as VmGuestEngine
  const told: unknown[] = []
  const hear = (message: unknown) => void told.push(message)
  subscribe('lab.fork.snapshot_entries_left_out', hear)
  t.after(() => unsubscribe('lab.fork.snapshot_entries_left_out', hear))
  const pod = snapshotPodOf(candidate, {} as Parameters<typeof snapshotPodOf>[1], [])
  await pod.start(guestEngine, t.signal, new Map(pod.images.map(image => [image, image])))

  const streams = readdirSync(dir)
    .filter(name => name.startsWith('stream.'))
    .map(name => readFileSync(join(dir, name), 'utf8').split('\0').slice(0, -1))
    // The endpoint of the CLI is looked up once, too.
    .filter(([verb]) => verb === 'run')
  for (const argv of streams) assertSandboxRuleArgv(argv, 'lab')
  const readers = streams.filter(argv => argv.includes('DAC_READ_SEARCH'))
  assert.equal(streams.length, 2 * readers.length, 'every stream is a root reader and its writer')
  const sliceOf = (user: string): Slice => {
    const [uid, gid] = user.split(':').map(Number)
    const mine = readers.filter(argv => {
      const plan = JSON.parse(argv.at(-1) ?? '') as { uid: number; gid: number }
      return plan.uid === uid && plan.gid === gid
    })
    const written = streams.filter(argv => flagValues(argv, '--user')[0] === user)
    const [[reader], [writer]] = [mine, written]
    assert.ok(reader && writer && mine.length === 1 && written.length === 1, `one copy for ${user}`)
    const into = flagValues(writer, '--mount')[0] ?? ''
    const seeding = calls.find(argv => argv[0] === 'run' && argv.includes(into))
    return { reader, writer, seeding: seeding ?? assert.fail('its volume was never seeded') }
  }
  const mountsOf = (image: string): string[] =>
    flagValues(
      calls.find(argv => argv[0] === 'run' && argv.includes('--detach') && argv.includes(image)) ??
        assert.fail(`${image} was never run`),
      '--mount',
    )
  const copied = calls.filter(argv => argv.includes('cp'))
  return { told, readers, sliceOf, mountsOf, copied }
}

const [APP_USER, OTHER_USER] = ['1000:1000', '2000:2000']
const intoOf = ({ writer }: Slice): string =>
  /source=([^,]+)/.exec(flagValues(writer, '--mount')[0] ?? '')?.[1] ?? assert.fail('no volume')
/** The guest's own witness directory, which every container of a pod gets beside its mounts. */
const WITNESS = 'type=bind,source=/run/kovo-witness,target=/run/kovo-witness'
const mounted = (volume: string, at = ''): string[] => [
  `type=volume,source=${volume},target=/secrets,volume-subpath=kovo-clone${at},readonly`,
]

test('each user has one copy of the volume in the pod, and only its own containers mount it', async t => {
  const siblings = [sibling('cache', OTHER_USER, 'cache'), sibling('worker', OTHER_USER, 'work')]
  const pod = await podOf(t, APP_USER, siblings)
  assert.equal(pod.readers.length, 2)
  const [own, others] = [pod.sliceOf(APP_USER), pod.sliceOf(OTHER_USER)]
  const [ownVolume, othersVolume] = [intoOf(own), intoOf(others)]
  assert.equal(new Set([ownVolume, othersVolume, VOLUME]).size, 3)
  for (const volume of [ownVolume, othersVolume]) assert.match(volume, /^kovo-lab-vol-runro-ro-/)
  assert.deepEqual(pod.mountsOf('app:1'), mounted(ownVolume))
  assert.deepEqual(pod.mountsOf('cache:1'), [...mounted(othersVolume, '/cache'), WITNESS])
  assert.deepEqual(pod.mountsOf('worker:1'), [...mounted(othersVolume, '/work'), WITNESS])
  const roots = ({ reader }: Slice) =>
    (JSON.parse(reader.at(-1) ?? '') as { roots: string[] }).roots
  assert.deepEqual([roots(own), roots(others)], [[''], ['cache', 'work']])
  const message = { by: 1, runId: 'run-ro', volume: VOLUME, entries: 2 }
  assert.deepEqual(pod.told, [message, message])
  assert.deepEqual(pod.copied, [], 'a copy nothing writes is not copied again')
})

test('one user alone has its copy under the name of the live volume', async t => {
  const pod = await podOf(t, APP_USER, [sibling('worker', APP_USER, null)])
  assert.equal(intoOf(pod.sliceOf(APP_USER)), VOLUME)
  assert.deepEqual(pod.mountsOf('app:1'), mounted(VOLUME))
  assert.deepEqual(pod.mountsOf('worker:1'), [...mounted(VOLUME), WITNESS])
})

// ---- (3) a real engine ----

test('real engine: each user opens in its copy what it may open live, and root-only files stay out', async t => {
  if (process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1')
    return t.skip('live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run')
  const pod = await podOf(t, APP_USER, [sibling('worker', OTHER_USER, null)])
  const tag = `kovo-ro-${randomBytes(4).toString('hex')}`
  const raw = async (...args: string[]): Promise<string> => (await exec('docker', args)).stdout
  const [live, ...guests] = [`${tag}-live`, `${tag}-app`, `${tag}-other`] as const
  t.after(async () => void (await raw('volume', 'rm', '--force', live, ...guests)))
  for (const volume of [live, ...guests]) await raw('volume', 'create', ...kovoOwned, volume)
  const hardened = [
    ...['run', '--rm', '--pull=never', '--network', 'none', '--cap-drop', 'ALL'],
    ...['--security-opt', 'no-new-privileges', '--log-driver', 'none'],
  ]
  const fill = `cd /v; mkdir pass shut
for f in app other root-only pass/key pass/root-only shut/key 'odd
\\t name'; do printf %s "$f" > "$f"; done
chmod 0400 app root-only pass/root-only; chmod 0440 other; chmod 0444 pass/key shut/key
ln -s app link; chown 1000:1000 app; chown 0:2000 other; chmod 0700 shut; chmod 0711 pass .`
  await raw(
    ...[...hardened, '--cap-add', 'CHOWN', '--user', '0:0', '--volume', `${live}:/v`],
    ...[RELAY, 'sh', '-ec', fill],
  )
  /** Every file of `/v` it can open, by name, as `user` over `mount`. */
  const LIST = `
const fs = require('fs')
const open = {}
for (const f of ['app', 'other', 'link', 'root-only', 'pass/key', 'pass/root-only', 'shut/key', 'odd\\n\\\\t name'])
  try { open[f] = fs.readFileSync('/v/' + f, 'utf8') } catch {}
console.log(JSON.stringify(open))`
  const opened = async (user: string, mount: string) =>
    JSON.parse(await raw(...hardened, '--user', user, '--mount', mount, RELAY, 'node', '-e', LIST))
  for (const [user, guest, own] of [
    [APP_USER, guests[0], { app: 'app', link: 'app' }],
    [OTHER_USER, guests[1], { other: 'other' }],
  ] as const) {
    const slice = pod.sliceOf(user)
    const into = intoOf(slice)
    const here = (argv: readonly string[]): string[] =>
      argv.map(word => word.replace(`source=${VOLUME},`, `source=${live},`).replace(into, guest))
    await raw(...here(slice.seeding))
    await using scope = new RunScope(t.signal)
    const start = (argv: string[]) =>
      spawnDisposable(scope, 'docker', argv, { stdio: 'pipe' }).child
    const reader = start(here(slice.reader))
    const writer = start(here(slice.writer))
    assert.ok(reader.stdout && writer.stdin)
    reader.stdout.pipe(writer.stdin)
    writer.stdout?.resume()
    const said: string[] = []
    reader.stderr?.on('data', chunk => said.push(String(chunk)))
    writer.stderr?.on('data', chunk => said.push(String(chunk)))
    const codes = await Promise.all(
      [reader, writer].map(child => new Promise(resolve => child.once('close', resolve))),
    )
    assert.deepEqual(codes, [0, 0], said.join(''))
    const inLive = await opened(user, `type=volume,source=${live},target=/v,readonly`)
    const odd = { 'odd\n\\t name': 'odd\n\\t name' }
    assert.deepEqual(inLive, { 'pass/key': 'pass/key', ...odd, ...own })
    const [copy = ''] = mounted(guest)
    assert.deepEqual(await opened(user, copy.replace('target=/secrets', 'target=/v')), inLive)
    const lines = said.join('').trim().split('\n')
    assert.equal(lines.length, 4, 'the other user, two of root, and a directory not entered')
  }
})
