/**
 * One VM clone that fails costs its own checkout alone; only a template that is no longer what was sealed ends cloning for
 * the run.
 *
 *   (1) `$0`, no Docker, no KVM: the real materializer and the real run template over a scripted QEMU;
 *   (2) with `KOVO_REQUIRE_KVM_TESTS=1`, the real thing: a real guest whose first clone is frozen half restored until its
 *       restore times out. A missing `/dev/kvm`, artifact, Docker or image FAILS it (images are never pulled).
 *
 * @landing-docker-images python:3.12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { constants } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { promisify } from 'node:util'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { VM_SNAPSHOT_ENGINE } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { ForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { restoreClone } from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { templateFiles } from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { composeProjectLabel, removeEngineLeftovers } from './helpers/engine-leftovers.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { HEALTHY, runOver, scripted } from './helpers/scripted-qemu.ts'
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

describe('a run over one sealed template', () => {
  it('clones again after a start that QEMU refused', async t => {
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const failures = published(t, 'lab.fork.vm_clone_failed')
    const { input, signal, nothingLeft } = await scripted(t, { ...HEALTHY, refusals: ['no luck'] })
    const { run, target } = runOver(input)
    const first = await run.clone(target, signal)
    assert.ok(first.kind === 'clone_failed', JSON.stringify(first))
    assert.match(first.reason, /^VM clone restore: no luck /)
    nothingLeft()
    const { reason } = first
    assert.equal(failures.length, 1)
    const { forkId, ...failure } = failures[0] ?? {}
    assert.match(String(forkId), /^kovo-vmfork-/)
    assert.deepEqual(failure, { by: 1, runId: 'run-cont', templateId: 't1', reason })

    const second = await run.clone(target, signal)
    assert.ok(second.kind === 'launched', second.kind)
    t.after(() => second.lease.lifetime.close())
    assert.equal(second.lease.universe.entropy.kind, 'template_clone')
    assert.equal(run.freshGradeOf({ id: 'app-a' }), 'template_clone')
    assert.equal((await second.lease.lifetime.close()).kind, 'gone')
    assert.deepEqual([cold.length, failures.length], [0, 1])
    nothingLeft()
    await run.close()
  })

  const breaches: readonly (readonly [string, (dir: string) => void, RegExp])[] = [
    [
      'an altered vmstate',
      dir => appendFileSync(templateFiles(dir).vmstate, '!'),
      /mismatch on vmstateSha256$/,
    ],
    [
      'an altered disk',
      dir => appendFileSync(templateFiles(dir).disk, '!'),
      /mismatch on templateDiskSha256$/,
    ],
    ['a missing RAM file', dir => rmSync(templateFiles(dir).ram), /template: ENOENT/],
    [
      'a corrupt identity',
      dir => writeFileSync(templateFiles(dir).identity, '{'),
      /template: .*JSON/,
    ],
  ]
  for (const [what, breach, why] of breaches)
    it(`goes cold for good on ${what}, and starts no VM`, async t => {
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const failures = published(t, 'lab.fork.vm_clone_failed')
      const { input, signal, starts, nothingLeft } = await scripted(t, HEALTHY)
      const { run, target } = runOver(input)
      breach(input.template.dir)
      for (let at = 0; at < 2; at += 1)
        assert.equal((await run.clone(target, signal)).kind, 'cold_docker_only')
      assert.equal(cold.length, 1)
      assert.match(String(cold[0]?.detail), why)
      assert.deepEqual([failures, starts()], [[], []])
      assert.equal(run.freshGradeOf({ id: 'app-a' }), 'independent_boot')
      nothingLeft()
      await run.close()
    })

  it('blames the clone, not the template, when the host ran out of file handles', async t => {
    const { input, starts } = await scripted(t, HEALTHY)
    const short = Object.assign(new Error('EMFILE: too many open files'), {
      errno: -constants.errno.EMFILE,
    })
    const template = {
      ...input.template,
      get dir(): string {
        throw short
      },
    }
    assert.deepEqual(await restoreClone({ ...input, template }), {
      kind: 'clone_failed',
      reason: 'VM clone restore: template: EMFILE: too many open files',
    })
    assert.deepEqual(starts(), [])
  })
})

const exec = promisify(execFile)
const docker = async (...args: string[]) => (await exec('docker', args)).stdout.trim()

/** Answers how many notes its SQLite file holds. */
const APP = `
import http.server, os, sqlite3
def db(): return sqlite3.connect(os.environ["DB_FILE"])
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with db() as c: body = b"%d" % c.execute("SELECT count(*) FROM notes").fetchone()[0]
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
if not os.path.exists(os.environ["DB_FILE"]):
    with db() as c: c.executescript("CREATE TABLE notes (id INTEGER PRIMARY KEY); INSERT INTO notes VALUES (1)")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`

/**
 * `sh -c <this> sh <evidence dir> <the real QEMU's launcher and arguments>`: starts the real QEMU, stops it
 * once its control socket is there and its snapshot not loaded yet, notes its pid and never returns.
 */
const FREEZE_QEMU = `
evidence=$1; shift
printf '%s\\n' "$@" > "$evidence/argv"
take=
for arg; do [ "$take" ] && qmp=$arg; take=; [ "$arg" = -qmp ] && take=1; done
qmp=\${qmp#unix:}; qmp=\${qmp%%,*}
"$@" &
pid=$!
until [ -S "$qmp" ]; do kill -0 "$pid" || exit 1; sleep 0.01; done
kill -STOP "$pid"
echo "$pid" > "$evidence/pid"
exec sleep 600
`

/** Pids whose command line names `text`. */
const naming = (text: string): string[] =>
  readdirSync('/proc').filter(pid => {
    try {
      return Number(pid) > 0 && readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(text)
    } catch {
      return false // it just ended
    }
  })

it(
  'a real clone that times out half restored is removed, and the next checkouts are cloned',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    await provisionedCloningHost(t.signal)
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const captured = published(t, 'lab.fork.vm_template_captured')
    const served = published(t, 'lab.fork.vm_clone_served')
    const runId = `vmrecover-${process.pid}-${Date.now().toString(36)}`
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    t.after(
      recordRunForkLaunches(runId, (kind, _text, detail) => void events.push({ kind, detail })),
    )
    const [image, net] = [`kovo-vm-recover-app:${runId}`, `${runId}-net`]
    const dir = mkdtempSync(join(VM_CACHE, 'app-'))
    const netLabel = `dev.kovo.test=${runId}`
    // Last in, first out: the forks end before the app and its network.
    const teardown = new RunScope()
    t.after(() => teardown.dispose())
    teardown.defer(() => rmSync(dir, { recursive: true, force: true }))
    teardown.defer(() =>
      removeEngineLeftovers('docker', {
        labels: [composeProjectLabel(runId), netLabel],
        images: [image],
      }),
    )
    const [context, evidence] = [join(dir, 'context'), join(dir, 'evidence')]
    for (const path of [context, evidence]) mkdirSync(path)
    writeFileSync(join(context, 'app.py'), APP)
    const own = 'RUN mkdir -p /srv/data && chown 1000:1000 /srv/data'
    const from = `FROM python:3.12-alpine\n${own}\nCOPY --chmod=644 app.py /\n`
    writeFileSync(join(context, 'Dockerfile'), from)
    await docker('build', '--quiet', '--network=none', '--tag', image, context)
    await docker('network', 'create', ...strangerOwned, '--label', netLabel, net)
    await docker(
      ...['run', '--detach', ...strangerOwned, '--name', runId, '--network', net, '--pull=never'],
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--label', composeProjectLabel(runId)],
      ...['--label', 'com.docker.compose.service=web'],
      ...['--label', 'com.docker.compose.oneoff=False'],
      ...['--memory', '256m', '--publish', '127.0.0.1::3000'],
      ...['--env', 'DB_FILE=/srv/data/app.db', image, 'python3', '/app.py'],
    )
    const origin = `http://${await docker('port', runId, '3000/tcp')}`
    const ask = async (at: string) => (await fetch(at, { signal: t.signal })).text()
    const deadline = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
    while ((await ask(origin).catch(() => '')) !== '1') {
      deadline.throwIfAborted()
      await new Promise(resolve => setTimeout(resolve, 100))
    }

    let restores = 0
    let templateDir = ''
    const real = hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS)
    const snapshots: ForkSnapshots = {
      eligibilityOf: candidate => real.eligibilityOf(candidate),
      engine: {
        capture: VM_SNAPSHOT_ENGINE.capture,
        restore: input => {
          restores += 1
          templateDir = input.template.dir
          if (restores > 1) return VM_SNAPSHOT_ENGINE.restore(input)
          const { host } = input.ports
          const argv = ['/bin/sh', '-c', FREEZE_QEMU, 'sh', evidence, ...host.qemu.argv]
          const frozen = { ...host, qemu: { ...host.qemu, argv } }
          return VM_SNAPSHOT_ENGINE.restore({
            ...{ ...input, ports: { ...input.ports, host: frozen } },
            target: { healthTimeoutMs: 5_000 },
          })
        },
      },
    }
    const engine: DockerRunner = (argv, signal, role) =>
      runEngineArgv(argv, signal, role ?? 'lab', process.env)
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
      snapshots,
    })
    teardown.defer(() => router.disposeAll())
    const port = router.portFor(runId, origin)
    const open = async () => {
      const out = await port.fork(t.signal, FRESH_STATE)
      const fork = out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
      assert.equal(await ask(fork.origin), '1')
      return fork
    }

    const first = await open()
    assert.equal(first.entropy.kind, 'independent_boot', 'the half-restored VM is never served')
    assert.deepEqual([captured.length, restores, served.length], [1, 1, 0])
    // The clone really was a running QEMU, and everything of it is gone.
    const pid = readFileSync(join(evidence, 'pid'), 'utf8').trim()
    const argv = readFileSync(join(evidence, 'argv'), 'utf8').split('\n')
    const after = (flag: string): string => argv[argv.indexOf(flag) + 1] ?? assert.fail(flag)
    const disk = /,file\.filename=([^,]+)/.exec(after('-blockdev'))?.[1]
    const overlayDir = dirname(disk ?? assert.fail('no disk'))
    const socketDir = dirname(after('-qmp').slice('unix:'.length).split(',')[0] ?? '')
    assert.match(pid, /^\d+$/)
    for (const vmDir of [overlayDir, socketDir]) {
      assert.match(vmDir, /\/kovo-lab-vm-/)
      assert.deepEqual([existsSync(vmDir), naming(vmDir)], [false, []], vmDir)
    }
    const record = readLabRunRecord(stateDir, runId)
    assert.deepEqual([record?.vmClones ?? [], record?.vmTemplates?.length], [[], 1])
    const failures = events.filter(({ kind }) => kind === 'lab.fork.vm_clone_failed')
    assert.equal(failures.length, 1, JSON.stringify(events))
    assert.match(
      String(failures[0]?.detail['reason']),
      /^VM clone restore: The operation was aborted due to timeout/,
    )

    const clones = [await open(), await open()]
    assert.deepEqual(
      clones.map(({ entropy }) => entropy.kind),
      ['template_clone', 'template_clone'],
    )
    assert.deepEqual([captured.length, restores, served.length], [1, 3, 2])
    assert.equal(cold.length, 0, 'snapshot_cold_docker_only === 0')

    // The negative pin: without its files the template serves nobody, and the run stops asking it.
    rmSync(templateFiles(templateDir).vmstate)
    for (let at = 0; at < 2; at += 1) assert.equal((await open()).entropy.kind, 'independent_boot')
    assert.deepEqual([restores, cold.length], [4, 1])
    assert.match(String(cold[0]?.detail), /^VM clone restore: template: ENOENT/)
    assert.equal(events.filter(({ kind }) => kind === 'lab.fork.vm_clone_failed').length, 1)

    await router.disposeRun(runId)
    assert.equal(readLabRunRecord(stateDir, runId), null)
    assert.deepEqual(naming(stateDir), [])
  },
)
