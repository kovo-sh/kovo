/**
 * `app-a` runs as `10001` with `WORKDIR /data` on a SQLite volume, and no layer of its image holds `/data`. Rootless Podman
 * gives that volume to the app's user; a guest's Docker leaves its root `0:0`, where no unprivileged writer can put a copy.
 *
 *   (1) `$0`, no engine: where each kind of image's volume is copied, and how the app then mounts it;
 *   (2) the exact probe that tells them apart, on a real Docker engine (`KOVO_REQUIRE_DOCKER_TESTS=1`: a missing one fails);
 *   (3) with `KOVO_REQUIRE_KVM_TESTS=1`, the real thing: rootless Podman, a real guest, an unreadable secrets volume and three
 *       attested sidecars, one of them bound to a canary broker. A missing `/dev/kvm`, `podman` or image FAILS it.
 *
 * @landing-docker-images python:3.12-alpine node:24-bookworm-slim alpine:3.24.0
 * @landing-requires-kvm
 * @landing-requires-podman
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import {
  registerCanaryRelayBinding,
  unregisterCanaryRelayBinding,
} from '../src/server/core/ports/canary-relay-binding.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import {
  listenDisposableStream,
  spawnDisposable as spawnOnHost,
} from '../src/server/runtime/disposable-handles.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { ForkDb } from '../src/server/runtime/lab/lab-fork-launch-pipeline.ts'
import { hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import {
  importDatabases,
  seededRootProbeArgv,
} from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import { forkVolumeMountArgs } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import {
  NO_RUN_RELAYS,
  REQUIRE_KVM,
  VM_CACHE,
  provisionedCloningHost,
  published,
} from './helpers/vm-host-artifacts.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const exec = promisify(execFile)
const USER = '10001:10001'
const LIVE = {
  ...{ kind: 'volume', volumeName: 'app-a_data', volumeNonce: '', dataDir: '/data' },
  ...{ baselineVolume: null, user: USER },
} as const
const SQLITE: ForkDb = {
  kind: 'sqlite',
  s0: {
    file: '/data/s0.db',
    live: { engine: 'sqlite', container: 'app-a', file: '/data/app.db' },
    copy: { kind: 'volume', liveVolume: LIVE.volumeName, volume: 'app-a-s0' },
  } as Extract<ForkDb, { kind: 'sqlite' }>['s0'],
  staging: {
    kind: 'in_place',
    rewrite: { kind: 'exact_volume_clone', volume: LIVE, liveFile: '/data/app.db' },
  } as Extract<ForkDb, { kind: 'sqlite' }>['staging'],
}

describe('the SQLite volume of a pod', () => {
  type Transfer = Parameters<typeof importDatabases>[0]
  async function imported(root: Awaited<ReturnType<Transfer['seededRoot']>>) {
    const copies: Parameters<Transfer['volume']>[0][] = []
    const probed: Parameters<Transfer['seededRoot']>[0][] = []
    const transfer: Transfer = {
      volume: async copy => void copies.push(copy),
      seededRoot: async asked => {
        probed.push(asked)
        return root
      },
    }
    const app = { image: 'app-a:1', relayImage: 'relay:1', containerName: 'fork-1' }
    const { bound } = await importDatabases(transfer, SQLITE, app)
    assert.ok(bound?.volume.kind === 'clone')
    const { live, cloneName, layout } = bound.volume
    const mount = ['--mount', 'type=volume,source=app-a_data,target=/data']
    assert.deepEqual(probed, [{ user: USER, seed: { image: 'app-a:1', dir: '/data' } }])
    assert.deepEqual(bound.sql, {
      kind: 'sql',
      connections: [{ engine: 'sqlite', container: 'fork-1', file: '/data/app.db' }],
      gaps: [],
    })
    return { copies, mount: forkVolumeMountArgs(mount, live, cloneName, layout)[1] }
  }

  it('keeps the root an image that ships the directory seeds, owner and all', async () => {
    assert.deepEqual(await imported('own'), {
      copies: [
        {
          ...{ volume: 'app-a-s0', user: USER, seed: { image: 'app-a:1', dir: '/data' } },
          ...{ entry: '.', mountedAt: '/kovo-from' },
        },
      ],
      mount: 'type=volume,source=app-a-s0,target=/data',
    })
  })

  it('is laid out as an app mount where the image seeds a root the user does not own', async () => {
    assert.deepEqual(await imported('foreign'), {
      copies: [
        {
          ...{ volume: 'app-a-s0', user: USER, seed: { image: 'relay:1', dir: '/tmp' } },
          ...{ entry: 'kovo-clone', mountedAt: '/kovo-from/kovo-clone' },
        },
      ],
      mount: 'type=volume,source=app-a-s0,target=/data,volume-subpath=kovo-clone',
    })
  })

  it('is probed by a container with no user but its own and no capability', () => {
    const argv = seededRootProbeArgv({ user: USER, seed: { image: 'app-a:1', dir: '/data' } })
    assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
    assert.equal(argv[argv.indexOf('--user') + 1], USER)
    assert.equal(argv[argv.indexOf('--cap-drop') + 1], 'ALL')
    assert.equal(argv.includes('--cap-add'), false)
  })

  it('is told apart by what a real Docker engine seeds', async t => {
    const base = 'alpine:3.24.0'
    try {
      await exec('docker', ['image', 'inspect', base])
    } catch (err) {
      if (process.env.KOVO_REQUIRE_DOCKER_TESTS === '1') throw err
      return t.skip(`no Docker engine with ${base}`)
    }
    const tag = `kovo-seedroot-${process.pid}-${Date.now().toString(36)}`
    const docker = async (...args: string[]) => (await exec('docker', args)).stdout.trim()
    /** An image whose `/data` is what `make` leaves; its config names the directory either way. */
    const image = async (name: string, make: string): Promise<string> => {
      const container = `${tag}-${name}`
      t.after(() => exec('docker', ['rm', '--force', container]))
      const hardened = ['--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges']
      const caps = ['--cap-add=CHOWN', '--cap-add=FOWNER']
      await docker('run', '--name', container, ...hardened, ...caps, base, 'sh', '-c', make)
      const ref = `${tag}:${name}`
      t.after(() => exec('docker', ['rmi', '--force', ref]))
      const config = ['--change', 'WORKDIR /data', '--change', `USER ${USER}`]
      await docker('commit', ...config, container, ref)
      return ref
    }
    for (const [name, make, root] of [
      ['shipped', 'mkdir /data && chown 10001:10001 /data', 'own'],
      ['missing', ':', 'foreign'],
      ['root-owned', 'mkdir /data', 'foreign'],
      // Writable, but `tar` cannot restore the mode and times of a root its user does not own.
      ['shared', 'mkdir /data && chmod 1777 /data', 'foreign'],
    ] as const) {
      const seed = { image: await image(name, make), dir: '/data' }
      assert.equal(await docker(...seededRootProbeArgv({ user: USER, seed })), root, name)
    }
  })
})

/** `/` answers its notes, `/add` adds one, `/root` its data directory's owner, `/get/<host>/<port>` reads a page there. */
const APP = `
import http.server, json, os, sqlite3, urllib.request
def sql(text):
    with sqlite3.connect("/data/app.db") as c: return c.execute(text).fetchall()
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        words = self.path.split("/")[1:]
        try:
            if words[0] == "add": sql("INSERT INTO notes (body) VALUES ('added')")
            body = json.dumps([row[0] for row in sql("SELECT body FROM notes ORDER BY id")])
            if words[0] == "root": body = f"{os.stat('/data').st_uid} {os.getcwd()} {sorted(os.listdir('/data/files'))}"
            if words[0] == "get": body = urllib.request.urlopen(f"http://{words[1]}:{words[2]}/", timeout=10).read().decode()
        except Exception as e: body = "failed: " + repr(e)
        raw = body.encode()
        self.send_response(200); self.send_header("content-length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
os.makedirs("/data/files", exist_ok=True)
open("/data/files/benign.txt", "w").close()
with sqlite3.connect("/data/app.db") as c:
    c.executescript("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) SELECT 'boot' WHERE NOT EXISTS (SELECT 1 FROM notes)")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`
/** Answers its own name to every request. */
const SIDECAR = `
import http.server, sys
class Named(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(sys.argv[1].encode())
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[2])), Named).serve_forever()
`

/** A listener at the canary socket in `dir`, held by a broker of this process until `scope` ends. */
async function bindCanary(scope: RunScope, dir: string): Promise<void> {
  const socketPath = join(dir, 'canary.sock')
  await listenDisposableStream(scope, socket => socket.destroy(), { socketPath })
  registerCanaryRelayBinding(socketPath)
  scope.defer(() => unregisterCanaryRelayBinding(socketPath))
}

/** Every relay process in rootless Podman's network namespace that serves the bridge at `gateway`. */
const relaysOf = (gateway: string): string[] =>
  readdirSync('/proc').filter(pid => {
    try {
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8')
      return cmdline.includes('--rootless-netns') && cmdline.includes(`"${gateway}"`)
    } catch {
      return false // not a process, or one that just ended
    }
  })

async function clonesOfAppA(t: TestContext): Promise<void> {
  await provisionedCloningHost(t.signal)
  const podman = async (...args: string[]) => (await exec('podman', args)).stdout.trim()
  const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
  const captured = published(t, 'lab.fork.vm_template_captured')
  const served = published(t, 'lab.fork.vm_clone_served')
  const runId = `sqlown-${process.pid}-${Date.now().toString(36)}`
  const [dir, sockets] = [mkdtempSync(join(VM_CACHE, 'app-')), mkdtempSync('/var/tmp/kvs-')]
  const [base, image] = [`localhost/kovo-sqlown-base:${runId}`, `localhost/kovo-sqlown:${runId}`]
  const [net, data, secrets] = [`${runId}-net`, `${runId}-data`, `${runId}-secrets`]
  const [mail, idp, oob] = [`${runId}-mail`, `${runId}-idp`, `${runId}-oob`]
  const layer = `${runId}-layer`
  // Last in, first out: the run ends before its stack, and its stack before the engine endpoint.
  const teardown = new RunScope()
  t.after(() => teardown.dispose())
  teardown.defer(async () => {
    await podman('rm', '--force', '--ignore', '--time', '0', runId, mail, idp, oob, layer)
    await podman('volume', 'rm', '--force', data, secrets)
    await podman('network', 'rm', '--force', net)
    await podman('image', 'rm', '--force', image, base).catch(() => '')
    for (const path of [dir, sockets]) rmSync(path, { recursive: true, force: true })
  })
  const socket = join(sockets, 'podman.sock')
  spawnOnHost(teardown, 'podman', ['system', 'service', '--time', '0', `unix://${socket}`], {
    stdio: 'ignore',
  })
  // What a fork reads of the operator's environment is this process's own.
  const { DOCKER_HOST, XDG_RUNTIME_DIR } = process.env
  teardown.defer(() => {
    for (const [key, was] of Object.entries({ DOCKER_HOST, XDG_RUNTIME_DIR }))
      if (was === undefined) delete process.env[key]
      else process.env[key] = was
  })
  process.env.DOCKER_HOST = `unix://${socket}`
  process.env.XDG_RUNTIME_DIR ??= `/run/user/${userInfo().uid}`
  const { env } = process
  const [context, oobDir] = [join(dir, 'context'), join(sockets, 'o')]
  for (const path of [context, oobDir]) mkdirSync(path)
  for (const [file, text] of Object.entries({ 'app.py': APP, 'sidecar.py': SIDECAR }))
    writeFileSync(join(context, file), text)
  const from = 'FROM docker.io/library/python:3.12-alpine\nCOPY --chmod=644 *.py /\n'
  writeFileSync(join(context, 'Dockerfile'), from)
  const relay = `docker.io/library/${LAB_PROXY_IMAGE_DEFAULT}`
  await podman('pull', '--quiet', '--policy', 'missing', relay)
  await podman('build', '--quiet', '--network=none', '--tag', base, context)
  // A builder makes the directory of a `WORKDIR`; a config set on a container's commit names it and no more.
  await podman('create', ...strangerOwned, '--name', layer, base)
  await podman(
    ...['commit', '--quiet', '--change', 'WORKDIR /data', '--change', `USER ${USER}`],
    ...[layer, image],
  )
  const hardened = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
  const bare = ['run', '--rm', '--network=none', ...hardened, '--workdir', '/', '--user', USER]
  assert.equal(await podman(...bare, image, 'sh', '-c', '[ -e /data ] || echo missing'), 'missing')
  await podman('volume', 'create', ...strangerOwned, secrets)
  await podman('volume', 'create', ...strangerOwned, data)
  await podman(
    ...['run', '--rm', '--network=none', ...hardened, '--user', '0:0', '--workdir', '/'],
    ...['--volume', `${secrets}:/secrets`, base, 'sh', '-c'],
    'umask 077; echo benign > /secrets/key; chmod 0711 /secrets; chmod 0400 /secrets/key',
  )
  await podman('network', 'create', ...strangerOwned, net)
  const joined = [...hardened, '--user', USER, '--memory', '256m', '--network', net]
  const sidecar = (name: string, alias: string, port: string, ...rest: string[]) =>
    podman(
      ...['run', '--detach', ...strangerOwned, '--name', name, '--network-alias', alias, ...joined],
      ...['--expose', port, ...rest, base, 'python3', '/sidecar.py', alias, port],
    )
  await bindCanary(teardown, oobDir)
  const peers = await Promise.all([
    sidecar(mail, 'sidecar-mail', '1025'),
    sidecar(idp, 'sidecar-idp', '9000'),
    sidecar(oob, 'sidecar-oob', '8080', '--volume', `${oobDir}:/run/oob`),
  ])
  await podman(
    ...['run', '--detach', ...strangerOwned, '--name', runId, ...joined],
    ...['--volume', `${data}:/data`],
    ...['--volume', `${secrets}:/secrets:ro`],
    ...['--label', `com.docker.compose.project=${runId}`],
    ...['--label', 'com.docker.compose.service=web'],
    ...['--label', 'com.docker.compose.oneoff=False'],
    ...['--publish', '127.0.0.1::3000', '--env', 'DB_FILE=/data/app.db'],
    ...[image, 'python3', '/app.py'],
  )
  const origin = `http://${await podman('port', runId, '3000/tcp')}`
  const ask = async (at: string, path = '/') =>
    (await fetch(at + path, { signal: t.signal })).text()
  const healthy = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
  while ((await ask(origin).catch(() => '')) !== '["boot"]')
    await delay(100, undefined, { signal: healthy })
  // A row no boot writes: a clone that has it has the live volume's own rows.
  const ROWS = '["boot", "added"]'
  assert.equal(await ask(origin, '/add'), ROWS)
  const ROOT = "10001 /data ['benign.txt']"
  assert.equal(await ask(origin, '/root'), ROOT, 'Podman gives the volume to its user')
  const denied = await podman('exec', runId, 'sh', '-c', 'cat /secrets/key 2>&1 || true')
  assert.match(denied, /Permission denied/)

  const engine: DockerRunner = (argv, signal, role) =>
    runEngineArgv(argv, signal, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, signal) => engine([...argv], signal),
    readSession: { kind: 'startup_one_shot' },
  }
  const stateDir = join(dir, 'state')
  const router = hostAttachForks({
    ...{ docker: engine, exec: run, env, healthTimeoutMs: 60_000 },
    ...{ s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: async () => async () => undefined },
    discover: (at, signal, attested) => discoverAttachLiveDbs(run, at, signal, attested),
    supervisor: new ContainerSupervisor({ docker: engine, stateDir, ownerPid: process.pid }),
    snapshots: hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS),
  })
  teardown.defer(() => router.disposeAll())
  router.attestBridgePeers(runId, new Set(peers))
  const port = router.portFor(runId, origin)
  const open = async () => {
    const out = await port.fork(t.signal, FRESH_STATE)
    return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
  }
  const forks = await Promise.all([open(), open()])
  assert.deepEqual(cold, [], 'snapshot_cold_docker_only === 0')
  assert.equal(captured.length, 1)
  assert.ok(served.length > 0, 'vm_clone_served > 0')
  const gateway = await podman(
    ...['network', 'inspect', '--format', '{{(index .Subnets 0).Gateway}}', net],
  )
  assert.ok(relaysOf(gateway).length > 0)

  const [first, second] = forks as [(typeof forks)[0], (typeof forks)[0]]
  for (const { origin: at, entropy } of forks) {
    assert.equal(entropy.kind, 'template_clone')
    assert.equal(await ask(at), ROWS)
    assert.equal(await ask(at, '/root'), ROOT, 'its own directory, as on Podman')
    for (const [alias, on] of [
      ['sidecar-mail', 1025],
      ['sidecar-idp', 9000],
      ['sidecar-oob', 8080],
    ] as const)
      assert.equal(await ask(at, `/get/${alias}/${on}`), alias)
  }
  assert.equal(await ask(first.origin, '/add'), '["boot", "added", "added"]')
  for (const at of [second.origin, origin]) assert.equal(await ask(at), ROWS, 'a copy of its own')

  await router.disposeRun(runId)
  assert.deepEqual(relaysOf(gateway), [], 'no relay process outlives the run')
}

it(
  'a SQLite app whose image lacks its volume directory is cloned beside unreadable secrets and three sidecars',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  clonesOfAppA,
)
