/**
 * A primary's tmpfs as rootless Podman reports it (`tmpcopyup` among its options) in a fork that a Docker engine runs: only
 * the options `docker run --tmpfs` accepts ride, and the template of such an app is captured and cloned in a real guest.
 *
 * Gate: the guest case runs only with `KOVO_REQUIRE_KVM_TESTS=1`, where a missing `/dev/kvm`, artifact, Docker or image
 * FAILS it (images are never pulled). A fork-runtime diff runs it before landing, on a node that has them:
 * @landing-docker-images python:3.12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, test } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  attachTmpfsMounts,
  sanitizeGuestTmpfsOptions,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { FRESH_STATE, hostAttachForks, databasesOf } from './helpers/fork-db-ports.ts'
import {
  NO_RUN_RELAYS,
  REQUIRE_KVM,
  VM_CACHE,
  provisionedCloningHost,
  published,
} from './helpers/vm-host-artifacts.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

/** What rootless Podman 6.2 `inspect` reports for `--tmpfs /tmp:size=64m,mode=1777`. */
const PODMAN_TMPFS = 'size=64m,mode=1777,rprivate,nosuid,nodev,tmpcopyup'

describe('sanitizeGuestTmpfsOptions', () => {
  it('keeps every accepted option in order, once, and always adds nosuid,nodev', () => {
    const accepted = [
      ...['rw', 'ro', 'exec', 'noexec', 'nosuid', 'nodev', 'size=64m', 'nr_inodes=100'],
      ...['nr_blocks=100', 'mode=1777', 'uid=1000', 'gid=1000'],
    ]
    assert.deepEqual(sanitizeGuestTmpfsOptions(accepted.join(',')), accepted)
    assert.deepEqual(sanitizeGuestTmpfsOptions('rw,rw,size=1m'), [
      ...['rw', 'size=1m', 'nosuid', 'nodev'],
    ])
    assert.deepEqual(sanitizeGuestTmpfsOptions(''), ['nosuid', 'nodev'])
  })

  it('drops suid, dev, what only Podman knows, unknown options and malformed ones', () => {
    for (const dropped of [
      ...['suid', 'dev', 'tmpcopyup', 'notmpcopyup', 'rprivate', 'x-unknown', 'x-unknown=1'],
      ...['size=', 'nr_inodes=', 'nr_blocks=', 'mode=', 'uid=', 'gid=', 'size', 'rw=1', '=1'],
    ])
      assert.deepEqual(
        sanitizeGuestTmpfsOptions(`rw,${dropped},size=64m`),
        ['rw', 'size=64m', 'nosuid', 'nodev'],
        dropped,
      )
  })
})

test('attachTmpfsMounts answers Podman-shaped tmpfs mounts with Docker options only', () => {
  const mounts = attachTmpfsMounts([{ kind: 'tmpfs', target: '/run/app', readOnly: true }], {
    '/tmp': 'rw,tmpcopyup,notmpcopyup,size=64m,mode=1777,uid=1000,gid=1000',
    '/cache': PODMAN_TMPFS,
  })
  assert.deepEqual(mounts, [
    {
      target: '/tmp',
      options: ['rw', 'size=64m', 'mode=1777', 'uid=1000', 'gid=1000', 'nosuid', 'nodev'],
    },
    { target: '/cache', options: ['size=64m', 'mode=1777', 'nosuid', 'nodev'] },
    { target: '/run/app', options: ['ro', 'nosuid', 'nodev'] },
  ])
})

const exec = promisify(execFile)
const docker = async (...args: string[]) => (await exec('docker', args)).stdout.trim()

/** Answers how many notes its SQLite file holds, once it wrote to its tmpfs. */
const APP = `
import http.server, os, sqlite3
def db(): return sqlite3.connect(os.environ["DB_FILE"])
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/tmp/probe", "w") as f: f.write("benign")
        with db() as c: body = b"%d" % c.execute("SELECT count(*) FROM notes").fetchone()[0]
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
if not os.path.exists(os.environ["DB_FILE"]):
    with db() as c: c.executescript("CREATE TABLE notes (id INTEGER PRIMARY KEY); INSERT INTO notes VALUES (1)")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`

test(
  'an attached app whose tmpfs carries tmpcopyup is captured and cloned in a real guest',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    await provisionedCloningHost(t.signal)
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const captured = published(t, 'lab.fork.vm_template_captured')
    const served = published(t, 'lab.fork.vm_clone_served')
    const runId = `vmtmpfs-${process.pid}-${Date.now().toString(36)}`
    const [image, net] = [`kovo-vm-tmpfs-app:${runId}`, `${runId}-net`]
    const dir = mkdtempSync(join(VM_CACHE, 'app-'))
    t.after(async () => {
      await docker('rm', '--force', runId).catch(() => '')
      await docker('network', 'rm', net).catch(() => '')
      await docker('image', 'rm', '--force', image).catch(() => '')
      rmSync(dir, { recursive: true, force: true })
    })
    const context = join(dir, 'context')
    mkdirSync(context)
    writeFileSync(join(context, 'app.py'), APP)
    const own = 'RUN mkdir -p /srv/data && chown 1000:1000 /srv/data'
    const from = `FROM python:3.12-alpine\n${own}\nCOPY --chmod=644 app.py /\n`
    writeFileSync(join(context, 'Dockerfile'), from)
    await docker('build', '--quiet', '--network=none', '--tag', image, context)
    const label = [...strangerOwned, '--label', `dev.kovo.test=${runId}`]
    await docker('network', 'create', ...label, net)
    const hardened = [
      ...['--pull=never', '--user', '1000:1000', '--cap-drop', 'ALL'],
      ...['--security-opt', 'no-new-privileges'],
    ]
    // The control: Docker refuses the very options the primary reports.
    await assert.rejects(
      docker(
        ...['run', '--rm', '--network=none', ...hardened],
        ...['--tmpfs', `/tmp:${PODMAN_TMPFS}`, image, 'true'],
      ),
      /invalid tmpfs option "tmpcopyup"/,
    )
    await docker(
      ...['run', '--detach', '--name', runId, ...label, '--network', net, ...hardened],
      ...['--label', `com.docker.compose.project=${runId}`],
      ...['--label', 'com.docker.compose.service=web'],
      ...['--label', 'com.docker.compose.oneoff=False'],
      ...['--memory', '256m', '--publish', '127.0.0.1::3000'],
      ...['--env', 'DB_FILE=/srv/data/app.db', '--tmpfs', '/tmp:size=64m,mode=1777'],
      ...[image, 'python3', '/app.py'],
    )
    const origin = `http://${await docker('port', runId, '3000/tcp')}`
    const ask = async (at: string) => (await fetch(at, { signal: t.signal })).text()
    const deadline = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
    while ((await ask(origin).catch(() => '')) !== '1') {
      deadline.throwIfAborted()
      await new Promise(resolve => setTimeout(resolve, 100))
    }

    // The real engine, whose document of the primary reads as rootless Podman's does.
    let podmanReads = 0
    const engine: DockerRunner = async (argv, signal, role) => {
      const out = await runEngineArgv(argv, signal, role ?? 'lab', process.env)
      if (argv[0] !== 'inspect' || !argv.includes('{{json .}}')) return out
      // One document a line: a topology reading inspects every running container at once.
      const lines = out.split('\n').map(line => {
        if (line.trim() === '') return line
        const doc = JSON.parse(line) as { Name?: string; HostConfig?: object }
        if (doc.Name !== `/${runId}`) return line
        podmanReads += 1
        const HostConfig = { ...doc.HostConfig, Tmpfs: { '/tmp': PODMAN_TMPFS } }
        return JSON.stringify({ ...doc, HostConfig })
      })
      return lines.join('\n')
    }
    const run: DbPlantExecutor = {
      run: (argv, signal) => engine([...argv], signal),
      listSqliteFiles: listDockerSqliteFiles,
      readSession: { kind: 'startup_one_shot' },
    }
    const stateDir = join(dir, 'state')
    const router = hostAttachForks({
      ...{ docker: engine, exec: run, env: process.env, healthTimeoutMs: 60_000 },
      ...{ s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
      ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
      discover: (at, signal, peers) => discoverAttachLiveDbs(run, at, signal, peers),
      supervisor: new ContainerSupervisor({ docker: engine, stateDir, ownerPid: process.pid }),
      snapshots: hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS),
    })
    t.after(() => router.disposeAll())
    const out = await router.portFor(runId, origin).fork(t.signal, FRESH_STATE)
    const fork = out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
    assert.deepEqual(cold, [], 'the capture never fell back to a cold launch')
    assert.ok(podmanReads > 0, 'the fork read the Podman-shaped document')
    assert.equal(fork.entropy.kind, 'template_clone')
    assert.equal(captured.length, 1)
    assert.equal(await ask(fork.origin), '1', 'the clone writes to its tmpfs and serves')
    assert.ok(served.length > 0)
    const cat = ['exec', fork.containerName, 'cat', '/proc/mounts']
    const mounts = (await databasesOf(fork).dbExecutor.run(cat, t.signal)).split('\n')
    const tmp = mounts.find(line => line.split(' ')[1] === '/tmp') ?? assert.fail('no /tmp mount')
    assert.match(tmp, /^tmpfs \/tmp tmpfs \S*\bnosuid,nodev\b\S*\bsize=65536k\b/)
    await fork.dispose()
    await router.disposeRun(runId)
    assert.equal(readLabRunRecord(stateDir, runId), null)
  },
)
