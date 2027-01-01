/**
 * Rung 1 (real engine) for the mounts a fork app launches with (`lab-fork-stack-mounts.ts`, `lab-fork-opaque-clone.ts`): a container DOES connect to a
 * live unix socket through a `readonly` bind (why no live bind is ever shared), while in the fork's own clone of
 * that bind, or of a volume, the copied socket refuses, files are the fork's to write (a read-only mount's stay read-only)
 * and the live source never changes; a socket created on the live bind after the clone never appears in it.
 * A root-seeded volume clones for an unprivileged fork user, who owns and writes the copy; a read-only volume that user
 * may not even list (root's `0700`), with no writer, is mounted as is instead of failing its copy.
 * What only the root reader may copy: `lab-fork-root-volume-copy-docker.test.ts` and its `-refusal-` sibling.
 *
 * Gate: it runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails the case. Every
 * container runs non-root, `--cap-drop ALL`, `no-new-privileges`, on `--network none` (SANDBOX-RULE); every volume
 * carries the run label and `t.after` reaps whatever is left.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { chmodSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_PROXY_IMAGE_DEFAULT, listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type {
  AttachForkVolumeClone,
  AttachMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { freezeAndCloneMounts } from './helpers/fork-app-mounts.ts'
import { fromTest } from './helpers/disposable.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import {
  ENGINE_SKIP,
  docker,
  mountArg,
  raw,
  requireEngine,
  scratchDir,
  together,
} from './helpers/lab-fork-real-docker.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

/** Connects to the unix socket `argv[1]` and prints `connected` or the error code. */
const CONNECT_JS =
  "const s=require('net').connect(process.argv[1],()=>{console.log('connected');s.end()});" +
  "s.on('error',e=>console.log(e.code))"

async function forkMountRoundTrip(t: TestContext): Promise<void> {
  // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
  const { signal } = t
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
  // The live app holding every one of them.
  const mounts = [bind, file, volume, rooted, roBind, secret]
  const primaryName = `kovo-lab-primary-${runId}`
  await using primary = new AsyncDisposableStack()
  primary.defer(async () => void (await raw(['container', 'rm', '--force', primaryName])))
  const primaryId = await docker(
    [
      ...['run', '--detach', ...strangerOwned, '--name', primaryName, '--pull=never'],
      ...['--network', 'none'],
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--log-driver', 'none', ...mounts.flatMap(m => ['--mount', mountArg(m)])],
      ...['--entrypoint', 'sleep', '--', image, '600'],
    ],
    signal,
  )

  const stateDir = scratchDir(t, 'kfmm-state-')
  const io = {
    docker,
    exec: {
      run: (argv: readonly string[], s?: AbortSignal) => docker([...argv], s),
      listSqliteFiles: listDockerSqliteFiles,
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const held: AttachForkVolumeClone[] = []
  const clones: AttachForkVolumeClone[] = []
  const own = await freezeAndCloneMounts(
    io,
    {
      ...{ runId, mounts },
      primaryUser: { kind: 'non_root', user: '1000:1000' },
      primary: { name: primaryName, id: primaryId.trim() },
      imageName: image,
      mountCache: new LabForkMountCache(),
    },
    { held, clones },
    signal,
  )
  assert.equal(own.at(-1)?.value, `type=volume,source=${secretVolume},target=/root,readonly`)
  // The directory it holds writable and read-only is one copy, and the writer-free read-only volume has none.
  assert.equal(clones.length, own.length - 2)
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
  assert.equal(dirClone.split(',')[1], roClone.split(',')[1])
  for (const made of [clones, held]) await reapForkClones(io, runId, made, run => run(), signal)
  const left = await raw(['volume', 'ls', '--format', '{{.Name}}', '--filter', `label=${label}`])
  assert.deepEqual(
    left.split('\n').filter(Boolean).sort(),
    [liveVolume, rootVolume, secretVolume].sort(),
    'every clone is reaped',
  )
}

test(
  'live daemon: a socket connects through a readonly bind, never through a fork clone of it',
  { skip: ENGINE_SKIP },
  async t => {
    requireEngine()
    await forkMountRoundTrip(t)
  },
)
