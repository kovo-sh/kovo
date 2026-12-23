/**
 * Rung 1 (real engine) for the mounts a fork app launches with (`lab-fork-app-mounts.ts`): a container DOES connect to a
 * live unix socket through a `readonly` bind (why no writable mount is ever shared), while in the fork's own clone of
 * that bind, or of a volume, the copied socket refuses, files are the fork's to write and the live source never changes.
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
import {
  cloneForkAppMounts,
  reapForkClones,
} from '../src/server/runtime/lab/lab-fork-app-mounts.ts'
import { unattestedHostMount } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'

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
          ...['--label', label, '--mount', mount, '--', image, 'node', '-e', script, arg],
        ],
        signal,
      )
    ).trim()

  // The premise: `readonly` never stops a connect, so admission refuses the bind while its socket exists.
  const shared = `type=bind,source=${dir},target=/srv/run,readonly`
  assert.equal(await node(shared, CONNECT_JS, '/srv/run/app.sock'), 'connected')
  const exec = { run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s) }
  const bind: AttachMount = { kind: 'bind', source: dir, target: '/srv/run', readOnly: false }
  assert.match((await unattestedHostMount(exec, [bind], signal)) ?? '', /app\.sock is a socket/)

  const file: AttachMount = { kind: 'bind', source: conf, target: '/etc/app.conf', readOnly: false }
  assert.equal(await unattestedHostMount(exec, [file], signal), null, 'a regular file is attested')
  const liveVolume = `kovo-lab-livevol-${runId}`
  await docker(['volume', 'create', '--label', label, liveVolume], signal)
  await node(
    `type=volume,source=${liveVolume},target=/home/node`,
    "const s=require('net').createServer().listen('/home/node/v.sock',()=>process.exit(0))",
    '',
  )
  const volume: AttachMount = {
    ...{ kind: 'volume', name: liveVolume, target: '/home/node', readOnly: false },
  }

  const stateDir = scratchDir(t, 'kfmm-state-')
  const io = {
    docker,
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  }
  const clones: AttachForkVolumeClone[] = []
  const own = await cloneForkAppMounts(
    io,
    {
      ...{ runId, writable: [bind, file, volume], forkUser: '1000:1000' },
      ...{ imageName: image, bindImage: image },
    },
    clones,
    signal,
  )
  const [dirClone = '', fileClone = '', volumeClone = ''] = own.map(o => o.value)
  assert.equal(await node(dirClone, CONNECT_JS, '/srv/run/app.sock'), 'ECONNREFUSED')
  assert.equal(await node(volumeClone, CONNECT_JS, '/home/node/v.sock'), 'ECONNREFUSED')
  const edit =
    "const f=require('fs'),p=process.argv[1];f.appendFileSync(p,'+fork');" +
    "console.log(f.readFileSync(p,'utf8'))"
  assert.equal(await node(dirClone, edit, '/srv/run/app.conf'), 'live+fork')
  assert.equal(await node(fileClone, edit, '/etc/app.conf'), 'live+fork')
  assert.equal(readFileSync(conf, 'utf8'), 'live', 'the live file never changes')

  await reapForkClones(io, runId, clones, run => run(), signal)
  const left = await raw(['volume', 'ls', '--format', '{{.Name}}', '--filter', `label=${label}`])
  assert.deepEqual(left.split('\n').filter(Boolean), [liveVolume], 'every clone is reaped')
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
