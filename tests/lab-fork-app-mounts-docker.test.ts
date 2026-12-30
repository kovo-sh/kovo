/**
 * Rung 1 (real engine) for the mounts a fork app launches with (`lab-fork-app-mounts.ts`): a container DOES connect to a
 * live unix socket through a `readonly` bind (why no live bind is ever shared), while in the fork's own clone of
 * that bind, or of a volume, the copied socket refuses, files are the fork's to write (a read-only mount's stay read-only)
 * and the live source never changes; a socket created on the live bind after the clone never appears in it.
 * A root-seeded volume clones for an unprivileged fork user, who owns and writes the copy; a read-only volume that user
 * may not even list (root's `0700`), with no writer, is mounted as is instead of failing its copy.
 * A root primary's volume holding a `0700` directory of `0600` files is copied through the read-only root reader and is
 * then the fork user's; a host bind, a volume backed by a host directory, and any volume of a non-root primary never are.
 *
 * Gate: with `KOVO_REQUIRE_DOCKER_TESTS=1` a missing daemon or image FAILS the case; unset, it is a named skip. Every
 * container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on `--network none` (SANDBOX-RULE); every volume
 * carries the run label and `t.after` reaps whatever is left.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { DEFAULT_UNPRIVILEGED_LAB_USER, LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/container-engine-runner.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { copyAppMount, reapForkClones } from '../src/server/runtime/lab/lab-fork-app-mounts.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import {
  LabVolumeCloneError,
  mountCloneValue,
} from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { freezeAndCloneMounts } from './helpers/fork-app-mounts.ts'
import { fromTest } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'

/** Why `image` cannot run here (no daemon, or the image is not cached), or `null` when it can. */
async function gapOf(image: string): Promise<string | null> {
  try {
    await execFileAsync('docker', ['info', '--format', '{{json .ServerVersion}}'], {
      timeout: 10_000,
    })
  } catch (err) {
    return `no docker daemon (${(err as Error).message.split('\n')[0]})`
  }
  try {
    await execFileAsync('docker', ['image', 'inspect', image], { timeout: 10_000 })
    return null
  } catch {
    return `${image} not cached locally (never pulled here)`
  }
}

function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout

const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

/** Connects to the unix socket `argv[1]` and prints `connected` or the error code. */
const CONNECT_JS =
  "const s=require('net').connect(process.argv[1],()=>{console.log('connected');s.end()});" +
  "s.on('error',e=>console.log(e.code))"

/** Runs independent probes at once; a failure surfaces only after every container exited, so the volume reap never races one. */
async function together(...probes: readonly (() => Promise<void>)[]): Promise<void> {
  const settled = await Promise.allSettled(probes.map(probe => probe()))
  const failed = settled.find(result => result.status === 'rejected')
  if (failed) throw failed.reason
}

async function forkMountRoundTrip(t: TestContext): Promise<void> {
  const signal = AbortSignal.timeout(110_000)
  const runId = `kfmm-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(async () => {
    const left = (await raw(['volume', 'ls', '--quiet', '--filter', `label=${label}`])).split('\n')
    const volumes = left.filter(Boolean)
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes]).catch(() => '')
  })
  const dir = realpathSync(scratchDir(t, 'kfmm-'))
  chmodSync(dir, 0o755)
  const conf = join(dir, 'app.conf')
  writeFileSync(conf, 'live')
  chmodSync(conf, 0o644)
  const sock = join(dir, 'app.sock')
  await listenDisposableStream(fromTest(t), socket => socket.end(), { socketPath: sock })
  chmodSync(sock, 0o777)
  const image = LAB_PROXY_IMAGE_DEFAULT
  const node = async (mount: string, script: string, arg: string): Promise<string> =>
    (
      await docker(
        [
          ...['run', '--rm', '--pull=never', '--network', 'none', '--user', '1000:1000'],
          ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
          ...[
            '--log-driver',
            'none',
            '--label',
            label,
            '--mount',
            mount,
            '--',
            image,
            'node',
            '-e',
            script,
            arg,
          ],
        ],
        signal,
      )
    ).trim()

  const reads = async (mount: string, script: string, arg: string, want: string): Promise<void> =>
    assert.equal(await node(mount, script, arg), want)

  // The premise: `readonly` never stops a connect, so the fork never mounts the live bind.
  const shared = `type=bind,source=${dir},target=/srv/run,readonly`
  const premise = () => reads(shared, CONNECT_JS, '/srv/run/app.sock', 'connected')
  const bind: AttachMount = { kind: 'bind', source: dir, target: '/srv/run', readOnly: false }
  const roBind: AttachMount = { ...bind, target: '/srv/ro', readOnly: true }
  const file: AttachMount = { kind: 'bind', source: conf, target: '/etc/app.conf', readOnly: false }
  const liveVolume = `kovo-lab-livevol-${runId}`
  const seedLive = async (): Promise<void> => {
    await docker(['volume', 'create', ...strangerOwned, '--label', label, liveVolume], signal)
    await node(
      `type=volume,source=${liveVolume},target=/home/node`,
      "const s=require('net').createServer().listen('/home/node/v.sock',()=>process.exit(0))",
      '',
    )
  }
  const volume: AttachMount = {
    ...{ kind: 'volume', name: liveVolume, target: '/home/node', readOnly: false },
  }

  // A root primary's volume: the engine seeds it from the image's root-owned dir, whoever the first container runs as.
  const rootVolume = `kovo-lab-rootvol-${runId}`
  const rootMount = `type=volume,source=${rootVolume},target=/etc/apt`
  const ownerOf = "console.log(require('fs').statSync(process.argv[1]).uid)"
  const seedRoot = async (): Promise<void> => {
    await docker(['volume', 'create', ...strangerOwned, '--label', label, rootVolume], signal)
    assert.equal(
      await node(rootMount, ownerOf, '/etc/apt/apt.conf.d'),
      '0',
      'the live tree is root-owned',
    )
  }
  const rooted: AttachMount = {
    ...{ kind: 'volume', name: rootVolume, target: '/etc/apt', readOnly: false },
  }

  // Root's own `0700` home, seeded into a volume: an unprivileged `cp -a` of it is EACCES.
  const secretVolume = `kovo-lab-secretvol-${runId}`
  const seedSecret = async (): Promise<void> => {
    await docker(['volume', 'create', ...strangerOwned, '--label', label, secretVolume], signal)
    await node(`type=volume,source=${secretVolume},target=/root`, '0', '')
  }
  const secret: AttachMount = {
    ...{ kind: 'volume', name: secretVolume, target: '/root', readOnly: true },
  }

  await together(premise, seedLive, seedRoot, seedSecret)
  // A container the engine lists: a survey that raced an unrelated removal asks whether the primary is still there.
  const primaryName = `kovo-lab-primary-${runId}`
  t.after(() => raw(['container', 'rm', '--force', primaryName]))
  const primaryId = await docker(
    [
      ...[
        'create',
        ...strangerOwned,
        '--name',
        primaryName,
        '--pull=never',
        '--network',
        'none',
        '--user',
        '1000:1000',
      ],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--log-driver', 'none', '--label', label, image, 'true'],
    ],
    signal,
  )

  const stateDir = scratchDir(t, 'kfmm-state-')
  const io = {
    docker,
    exec: {
      run: (argv: readonly string[], s?: AbortSignal) => docker([...argv], s),
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const held: AttachForkVolumeClone[] = []
  const clones: AttachForkVolumeClone[] = []
  const own = await freezeAndCloneMounts(
    io,
    {
      ...{ runId, mounts: [bind, file, volume, rooted, roBind, secret], forkUser: '1000:1000' },
      primaryUser: { kind: 'non_root', user: '1000:1000' },
      primary: { name: primaryName, id: primaryId.trim() },
      imageName: image,
      mountCache: new LabForkMountCache(),
    },
    { held, clones },
    signal,
  )
  assert.equal(own.at(-1)?.value, `type=volume,source=${secretVolume},target=/root,readonly`)
  assert.equal(clones.length, own.length - 1, 'the writer-free read-only volume has no clone')
  const [dirClone = '', fileClone = '', volumeClone = '', rootClone = '', roClone = ''] = own.map(
    o => o.value,
  )
  await together(
    () => reads(dirClone, CONNECT_JS, '/srv/run/app.sock', 'ECONNREFUSED'),
    () => reads(volumeClone, CONNECT_JS, '/home/node/v.sock', 'ECONNREFUSED'),
    () => reads(roClone, CONNECT_JS, '/srv/ro/app.sock', 'ECONNREFUSED'),
  )
  const late = join(dir, 'late.sock')
  await listenDisposableStream(fromTest(t), socket => socket.end(), { socketPath: late })
  chmodSync(late, 0o777)
  await together(
    () => reads(shared, CONNECT_JS, '/srv/run/late.sock', 'connected'),
    () => reads(roClone, CONNECT_JS, '/srv/ro/late.sock', 'ENOENT'),
    () =>
      assert.rejects(
        node(roClone, "require('fs').writeFileSync(process.argv[1],'x')", '/srv/ro/new'),
        /EROFS/,
      ),
  )
  const edit =
    "const f=require('fs'),p=process.argv[1];f.appendFileSync(p,'+fork');" +
    "console.log(f.readFileSync(p,'utf8'))"
  await together(
    () => reads(dirClone, edit, '/srv/run/app.conf', 'live+fork'),
    () => reads(fileClone, edit, '/etc/app.conf', 'live+fork'),
  )
  assert.equal(readFileSync(conf, 'utf8'), 'live', 'the live file never changes')
  assert.equal(await node(rootClone, ownerOf, '/etc/apt/apt.conf.d'), '1000', 'the fork owns it')
  assert.equal(await node(rootClone, edit, '/etc/apt/apt.conf.d/new'), '+fork')

  assert.equal(held.length, clones.length, 'each clone was made of its own S_0 copy')
  for (const made of [clones, held]) await reapForkClones(io, runId, made, run => run(), signal)
  const left = await raw(['volume', 'ls', '--format', '{{.Name}}', '--filter', `label=${label}`])
  assert.deepEqual(
    left.split('\n').filter(Boolean).sort(),
    [liveVolume, rootVolume, secretVolume].sort(),
    'every clone is reaped',
  )
}

const gap = await gapOf(LAB_PROXY_IMAGE_DEFAULT)
test(
  'live daemon: a socket connects through a readonly bind, never through a fork clone of it',
  { skip: gap !== null && !REQUIRE_DOCKER ? gap : false, timeout: 120_000 },
  async t => {
    assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
    await forkMountRoundTrip(t)
  },
)

/** A directory of the image that is `0:0` `0700` and holds a `0600` file: a volume mounted there is seeded with both. */
const ROOT_ONLY_DIR = '/var/cache/ldconfig'
const HARDENED = [
  ...['--rm', '--pull=never', '--network', 'none', '--cap-drop', 'ALL', '--read-only'],
  ...['--security-opt', 'no-new-privileges', '--log-driver', 'none'],
]

/** `docker`, failing as the lab's own engine runner does: with the exit status and stderr of the command. */
const engineCli: DockerRunner = async (args, signal, role) => {
  try {
    return await docker(args, signal, role)
  } catch (err) {
    const { code, stderr } = err as { readonly code?: unknown; readonly stderr?: string }
    if (typeof code !== 'number') throw err
    throw new EngineArgvExitError(`docker ${args[0]}: ${stderr}`, code, (stderr ?? '').trim())
  }
}

/** One run's real engine, copying mounts for the fork user a root primary's app gets. */
function copyRig(t: TestContext) {
  const signal = AbortSignal.timeout(50_000)
  const runId = `kfro-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(async () => {
    const left = await raw(['volume', 'ls', '--quiet', '--filter', `label=${label}`])
    const volumes = left.split('\n').filter(Boolean)
    if (volumes.length > 0) await raw(['volume', 'rm', '--force', ...volumes])
  })
  // The `run`s of the tar stream alone: every other one goes through this file's own `docker`.
  let streamed = 0
  let onStream = (): void => undefined
  const count = (message: unknown): void => {
    if ((message as { readonly verb: string }).verb !== 'run') return
    streamed += 1
    onStream()
  }
  subscribe('lab.sandbox_rule.allowlist_checked', count)
  t.after(() => unsubscribe('lab.sandbox_rule.allowlist_checked', count))
  const stateDir = scratchDir(t, 'kfro-state-')
  const supervisor = new ContainerSupervisor({ docker, stateDir, env: {} })
  const io = { docker: engineCli, supervisor }
  const owned = { runId, user: DEFAULT_UNPRIVILEGED_LAB_USER, imageName: LAB_PROXY_IMAGE_DEFAULT }
  return {
    ...{ label, signal },
    streamed: () => streamed,
    onStream: (then: () => void) => void (onStream = then),
    sh: async (mount: string, script: string, user = DEFAULT_UNPRIVILEGED_LAB_USER) => {
      const argv = ['run', ...HARDENED, '--user', user, '--label', label, '--mount', mount]
      return (await docker([...argv, LAB_PROXY_IMAGE_DEFAULT, 'sh', '-c', script], signal)).trim()
    },
    volume: async (name: string, ...options: string[]): Promise<AttachMount> => {
      await raw([
        'volume',
        'create',
        ...strangerOwned,
        '--label',
        label,
        ...options,
        `${name}-${runId}`,
      ])
      return { kind: 'volume', name: `${name}-${runId}`, target: ROOT_ONLY_DIR, readOnly: false }
    },
    copy: (live: AttachMount, primary: 'root' | 'non_root', within = signal) => {
      const primaryUser =
        primary === 'root'
          ? ({ kind: 'root' } as const)
          : ({ kind: 'non_root', user: owned.user } as const)
      return copyAppMount(io, { ...owned, primaryUser }, live, [], within)
    },
    containers: async () => (await raw(['ps', '-aq', '--filter', `label=${label}`])).trim(),
  }
}

const REAL = { skip: gap !== null && !REQUIRE_DOCKER ? gap : false, timeout: 60_000 }

test(
  'live daemon: a root primary volume of 0700 / 0600 root files is copied to its fork user',
  REAL,
  async t => {
    assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
    const r = copyRig(t)
    const live = await r.volume('secret-dir')
    assert.ok(live.kind === 'volume')
    const seeded = `type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`
    const stat = `stat -c '%u %a' ${ROOT_ONLY_DIR}`
    assert.equal(await r.sh(seeded, stat), '0 700')
    await assert.rejects(r.sh(seeded, `ls ${ROOT_ONLY_DIR}`), /Permission denied/)

    const { volume } = await r.copy(live, 'root')
    assert.equal(r.streamed(), 2, 'one reader and one writer')
    const owner = DEFAULT_UNPRIVILEGED_LAB_USER.split(':')[0]
    const clone = mountCloneValue(volume, ROOT_ONLY_DIR)
    const file = `${ROOT_ONLY_DIR}/aux-cache`
    assert.equal(
      await r.sh(clone, `${stat}; stat -c '%u %a' ${file}`),
      `${owner} 700\n${owner} 600`,
    )
    assert.ok(Number(await r.sh(clone, `cat ${file} | wc -c`)) > 0, 'its bytes are readable')
    assert.equal(await r.sh(clone, `echo fork > ${file} && cat ${file}`), 'fork')
    assert.equal(await r.sh(seeded, stat), '0 700', 'the live volume never changes')
    assert.equal(await r.containers(), '')
  },
)

test(
  'live daemon: the stream finishes what a denied copy left partial, links and modes included',
  REAL,
  async t => {
    assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
    const r = copyRig(t)
    const live = await r.volume('mixed-dir')
    assert.ok(live.kind === 'volume')
    // The image's `/etc`: links and readable files beside `0600` and `0640` ones of root.
    const seeded = `type=volume,source=${live.name},target=/etc`
    await assert.rejects(r.sh(seeded, 'cat /etc/.pwd.lock'), /Permission denied/)
    const { volume } = await r.copy(live, 'root')
    assert.equal(r.streamed(), 2)
    const tree = "cd /srv && find . -printf '%P %y %m %l\\n' | sort"
    const before = await r.sh(`type=volume,source=${live.name},target=/srv,readonly`, tree)
    assert.match(before, /^\.pwd\.lock f 600 $/m)
    assert.match(before, / l 777 \S+$/m)
    const clone = mountCloneValue(volume, '/srv')
    assert.equal(await r.sh(clone, tree), before)
    assert.equal(await r.sh(clone, 'find /srv ! -user 65534 -o -type f ! -readable'), '')
  },
)

test(
  'live daemon: the root reader opens no host path, and nothing its primary could not read',
  REAL,
  async t => {
    assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
    const r = copyRig(t)
    // No test may own a file as root here: a `0600` one of this user is as closed to the fork user.
    const dir = realpathSync(scratchDir(t, 'kfro-'))
    chmodSync(dir, 0o755)
    const key = join(dir, 'secret-key')
    writeFileSync(key, 'secret', { mode: 0o600 })
    const bind: AttachMount = { kind: 'bind', source: key, target: '/srv/key', readOnly: false }
    const options = ['type=none', 'o=bind', `device=${dir}`].flatMap(o => ['--opt', o])
    const denied = (err: unknown): boolean => err instanceof LabVolumeCloneError
    await together(
      () => assert.rejects(r.copy(bind, 'root'), denied),
      async () => assert.rejects(r.copy(await r.volume('bind-backed', ...options), 'root'), denied),
      async () => {
        const live = await r.volume('secret-dir')
        assert.ok(live.kind === 'volume')
        await r.sh(`type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`, ':')
        await assert.rejects(r.copy(live, 'non_root'), denied)
      },
    )
    assert.equal(r.streamed(), 0, 'no reader ever started')
  },
)

test(
  'live daemon: an abort while the stream starts stays that abort and leaves no helper',
  REAL,
  async t => {
    assert.equal(gap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${gap}`)
    const r = copyRig(t)
    const live = await r.volume('secret-dir')
    assert.ok(live.kind === 'volume')
    await r.sh(`type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`, ':')
    const caller = new AbortController()
    const gone = new Error('caller gone')
    r.onStream(() => r.streamed() === 2 && caller.abort(gone))
    const within = AbortSignal.any([caller.signal, r.signal])
    await assert.rejects(r.copy(live, 'root', within), gone)
    assert.equal(await r.containers(), '')
  },
)
