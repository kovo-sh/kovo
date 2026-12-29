/**
 * Rung 1 (real engine) for the mounts a fork app launches with (`lab-fork-app-mounts.ts`): a container DOES connect to a
 * live unix socket through a `readonly` bind (why no live bind is ever shared), while in the fork's own clone of
 * that bind, or of a volume, the copied socket refuses, files are the fork's to write (a read-only mount's stay read-only)
 * and the live source never changes; a socket created on the live bind after the clone never appears in it.
 * A root-seeded volume clones for an unprivileged fork user, who owns and writes the copy; a read-only volume that user
 * may not even list (root's `0700`), with no writer, is mounted as is instead of failing its copy.
 *
 * Gate: with `KOVO_REQUIRE_DOCKER_TESTS=1` a missing daemon or image FAILS the case; unset, it is a named skip. Every
 * container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on `--network none` (SANDBOX-RULE); every volume
 * carries the run label and `t.after` reaps whatever is left.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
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
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-app-mounts.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { freezeAndCloneMounts } from './helpers/fork-app-mounts.ts'
import { fromTest } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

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
    await docker(['volume', 'create', '--label', label, liveVolume], signal)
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
    await docker(['volume', 'create', '--label', label, rootVolume], signal)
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
    await docker(['volume', 'create', '--label', label, secretVolume], signal)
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
        '--name',
        primaryName,
        '--pull=never',
        '--network',
        'none',
        '--user',
        '1000:1000',
      ],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--label', label, image, 'true'],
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
