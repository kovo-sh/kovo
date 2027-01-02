/**
 * Docker boundary fidelity suite (shift-left, < 8s, $0 LLM): real `kovo-worker:v4` container checks that catch
 * host <-> container boundary regressions before a commit reaches `main`.
 *
 * Failure classes guarded:
 *   - multi-UID shared-plane / scratch EACCES under a hardened host umask 0077 (host uid != container uid 10001);
 *   - host vs container spill-namespace collisions in `/kovo-scratch/outputs/` (`turn-<n>.txt` vs `call-<n>.txt`);
 *   - missing worker toolchain binaries (exit 127) and prompt/runtime drift on absent ones (`curl`, `wget`);
 *   - orphan worker containers after an aborted session;
 *   - a setup that says "ready" on an engine where no scan worker starts;
 *   - a reviewer container whose wipe fails, so every command pays for a fresh one;
 *   - Chromium seccomp profile drift (the host headless Chromium boot leg lives in the UI tier:
 *     `tests/ui/host-chromium-loopback-boot.test.ts`).
 *
 * Every Docker check drives the production primitives (`LinuxWorkerBackend.openSession` with the real
 * `prepareStickyScratchDir` / `prepareRunSharedDir` mounts, `writeRepoTopologyDocs`, `openPageBundleArchive`,
 * `WorkerScratch` + `spillOversizedOutput`, the bridge's native `shell_exec`), multiplexed over ONE shared session
 * container. Docker checks skip only when `docker info` fails or the image is absent or stale (its
 * `kovo.worker.source_hash` label != `scripts/worker-source-hash.sh --print-hash`), and fail closed instead when
 * `KOVO_REQUIRE_DOCKER_TESTS=1` (CI docker-smoke job, merge-stream on a Docker host with a fresh image).
 *
 * Defensive QA verification only: temp dirs, benign canary contents, loopback-only browser target.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildRepoTopologyDigest,
  writeRepoTopologyDocs,
} from '../src/server/discovery/repo-topology.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createAttorneySandbox } from '../src/server/orchestration/judged-attorney-sandbox.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { spillOversizedOutput } from '../src/server/engine/coding-swarm/spill-output.ts'
import { startOneScanWorker } from '../src/server/app/rpc/scan-worker.ts'
import {
  dockerCliRunner,
  LinuxWorkerBackend,
  type WorkerSession,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  prepareRunSharedDir,
  prepareStickyScratchDir,
  WORKER_SCRATCH_MOUNT_TARGET,
  WORKER_SHARED_MOUNT_TARGET,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { runNamespace } from '../src/server/runtime/sandbox/worker-backend-types.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import type { ShellExecResult } from '../worker/protocol.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** The landing check names the image it built from the tree under test (merge-docker-suite.mts `kovo-worker:tree`). */
const IMAGE = process.env.KOVO_WORKER_IMAGE?.trim() || 'kovo-worker:v4'
const WORKER_UID = '10001'
const SUITE_BUDGET_MS = 10_000
const SOURCE_HASH_LABEL_FORMAT = '{{ index .Config.Labels "kovo.worker.source_hash" }}'
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const suiteStart = Date.now()

function docker(args: readonly string[], timeoutMs = 5_000) {
  return spawnSync('docker', args, { encoding: 'utf8', timeout: timeoutMs })
}

/** Why the real-Docker checks cannot run here, or `null` when the daemon and the worker image are both present. */
function dockerUnavailableReason(): string | null {
  const info = docker(['info', '--format', '{{.ServerVersion}}'])
  if (info.error || info.status !== 0)
    return `docker info failed: ${(info.stderr || String(info.error)).trim()}`
  const image = docker(['image', 'inspect', '--format', SOURCE_HASH_LABEL_FORMAT, IMAGE])
  if (image.status !== 0) return `image ${IMAGE} absent (build it with: npm run worker:build)`
  // A stale image speaks an older worker wire envelope (e.g. a shell_exec spill without `spillTruncated`), so its
  // results attest nothing about this tree: same identity primitive as pool-join.sh / worker-source-hash.sh.
  const want = spawnSync(
    'bash',
    [join(REPO_ROOT, 'scripts/worker-source-hash.sh'), '--print-hash'],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 5_000,
    },
  )
  if (want.status !== 0)
    return `worker-source-hash.sh failed: ${(want.stderr || String(want.error)).trim()}`
  const have = image.stdout.trim()
  if (have !== want.stdout.trim())
    return `image ${IMAGE} is stale (source_hash ${have || '<none>'} != worker/ ${want.stdout.trim()}; rebuild with: npm run worker:build)`
  return null
}

const dockerGap = dockerUnavailableReason()

/** Run `fn` under a hardened host umask 0077, always restoring the prior umask. */
async function withHardenedUmaskAsync<T>(fn: () => Promise<T>): Promise<T> {
  const prior = process.umask(0o077)
  try {
    return await fn()
  } finally {
    process.umask(prior)
  }
}

function readRepoFile(rel: string): string {
  return readFileSync(join(REPO_ROOT, rel), 'utf8')
}

describe('docker boundary fidelity: static parity (no Docker needed)', () => {
  test('Dockerfiles and compose files agree on the non-root uid, seccomp profile and hardening flags', () => {
    const prod = readRepoFile('Dockerfile')
    const worker = readRepoFile('worker/Dockerfile')
    assert.match(prod, /useradd --uid 10001 --gid 10001/)
    assert.match(prod, /^USER 10001:10001$/m)
    assert.match(worker, /^USER 10001:10001$/m)
    for (const rel of ['docker-compose.yml', 'packages/cli/assets/docker-compose.yml']) {
      const compose = readRepoFile(rel).replace(/^\s*#.*$/gm, '')
      assert.match(
        compose,
        /- seccomp=\.\/docker\/chromium-seccomp\.json$/m,
        `${rel}: chromium seccomp profile`,
      )
      assert.match(compose, /- no-new-privileges:true$/m, `${rel}: no-new-privileges`)
      assert.match(compose, /cap_drop:\n\s+- ALL$/m, `${rel}: cap_drop ALL`)
      assert.match(compose, /- kovo_scratch:\/scratch$/m, `${rel}: scratch volume`)
      assert.doesNotMatch(
        compose,
        /seccomp[=:]unconfined|privileged:\s*true|--no-sandbox/,
        `${rel}: no sandbox bypass`,
      )
    }
    // The production container's worker create args are the ones the shared container below runs with.
    const args = workerContainerCreateArgs({
      image: IMAGE,
      name: 'kovo-fidelity-static',
      assignmentId: randomUUID(),
      runLabel: 'fidelity-static',
      env: {},
    })
    const pairs = new Set(args.slice(0, -1).map((a, i) => `${a} ${args[i + 1]}`))
    for (const want of [
      '--user 10001:10001',
      '--network none',
      '--cap-drop ALL',
      '--security-opt no-new-privileges',
      '--log-driver none',
    ]) {
      assert.ok(pairs.has(want), `worker create args carry ${want}`)
    }
    assert.ok(args.includes('--read-only'), 'worker create args carry --read-only')
  })

  test('chromium-seccomp.json is valid, identical in every shipped copy, and only adds the userns syscalls', () => {
    const raw = readRepoFile('docker/chromium-seccomp.json')
    assert.equal(
      readRepoFile('packages/cli/assets/chromium-seccomp.json'),
      raw,
      'CLI asset copy drifted',
    )
    const profile = JSON.parse(raw) as {
      defaultAction: string
      syscalls: Array<{ names: string[]; action: string }>
    }
    assert.equal(profile.defaultAction, 'SCMP_ACT_ERRNO')
    const allowed = new Set(
      profile.syscalls.filter(s => s.action === 'SCMP_ACT_ALLOW').flatMap(s => s.names),
    )
    for (const name of ['chroot', 'clone', 'clone3', 'unshare'])
      assert.ok(allowed.has(name), `${name} allowed`)
    for (const name of [
      'mount',
      'ptrace',
      'bpf',
      'reboot',
      'kexec_load',
      'init_module',
      'pivot_root',
    ]) {
      assert.ok(!allowed.has(name), `capability-gated ${name} must stay denied`)
    }
  })

  test('Playwright is pinned to one lockfile version that the production Dockerfile installs browsers from', () => {
    const lock = JSON.parse(readRepoFile('package-lock.json')) as {
      packages: Record<string, { version?: string } | undefined>
    }
    const pkg = JSON.parse(readRepoFile('package.json')) as {
      dependencies: Record<string, string>
    }
    const core = lock.packages['node_modules/playwright-core']?.version
    assert.ok(core, 'playwright-core in package-lock.json')
    assert.equal(
      pkg.dependencies['playwright-core'],
      core,
      'playwright-core pinned exactly (no range)',
    )
    for (const name of ['@playwright/test', 'playwright']) {
      const v = lock.packages[`node_modules/${name}`]?.version
      if (v !== undefined)
        assert.equal(v, core, `${name} matches playwright-core (one browser revision)`)
    }
    const prod = readRepoFile('Dockerfile')
    assert.match(
      prod,
      /\.\/node_modules\/\.bin\/playwright-core install --only-shell --with-deps chromium/,
    )
    assert.match(prod, /PLAYWRIGHT_BROWSERS_PATH=\/opt\/ms-playwright/)
    assert.match(prod, /chmod -R a\+rX \/app \/opt\/ms-playwright/)
    assert.doesNotMatch(prod, /npx (?:-y )?playwright@/, 'never an unpinned playwright download')
  })
})

describe(
  'docker boundary fidelity: real kovo-worker:v4 container',
  { skip: dockerGap !== null && !REQUIRE_DOCKER ? dockerGap : false },
  () => {
    const tempRoots: string[] = []
    const cleanups: Array<() => void> = []
    const fidelityRun = `fidelity-${randomUUID()}`
    let backend: LinuxWorkerBackend
    let session: WorkerSession
    let scratchDir = ''
    let sharedDir = ''
    let bundlePath = ''
    const ac = new AbortController()

    /** Inline stdout of a non-spilled exec result (a spill here means the command output was unexpectedly large). */
    function stdoutOf(r: ShellExecResult): string {
      assert.equal(r.truncated, false, `unexpected spill: ${JSON.stringify(r)}`)
      return r.stdout
    }

    async function sh(command: string, maxInlineBytes?: number) {
      assert.ok(session.shellExec, 'session exposes native shell_exec')
      return session.shellExec(
        { command, timeoutMs: 5_000, ...(maxInlineBytes === undefined ? {} : { maxInlineBytes }) },
        ac.signal,
      )
    }

    before(async () => {
      assert.equal(dockerGap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${dockerGap}`)
      await withHardenedUmaskAsync(async () => {
        const fixtureRoot = mkdtempSync(join(tmpdir(), 'kovo-fidelity-repo-'))
        tempRoots.push(fixtureRoot)
        mkdirSync(join(fixtureRoot, 'src', 'views'), { recursive: true })
        writeFileSync(join(fixtureRoot, 'src', 'index.ts'), 'export const canary = 1\n')
        writeFileSync(join(fixtureRoot, 'src', 'views', 'page.html'), '<p>canary</p>\n')

        const shared = prepareRunSharedDir(process.env)
        const scratch = prepareStickyScratchDir(process.env)
        cleanups.push(shared.cleanup, scratch.cleanup)
        tempRoots.push(shared.sharedDir, dirname(scratch.scratchDir))
        sharedDir = shared.sharedDir
        scratchDir = scratch.scratchDir

        writeRepoTopologyDocs(buildRepoTopologyDigest(fixtureRoot), sharedDir)
        const archive = openPageBundleArchive({
          shared: { dir: sharedDir, containerDir: WORKER_SHARED_MOUNT_TARGET },
          scrub: text => text,
          onCounter: undefined,
        })
        bundlePath = archive.save({
          kind: 'html',
          body: '<html><body>fidelity canary bundle</body></html>',
          url: '/',
          persona: 'alice',
          upstreamTruncated: false,
        }).path

        backend = new LinuxWorkerBackend({ image: IMAGE, runId: fidelityRun })
        session = await backend.openSession(randomUUID(), ac.signal, { scratchDir, sharedDir })
      })
    })

    after(async () => {
      try {
        await session?.close()
      } finally {
        for (const cleanup of cleanups) cleanup()
        for (const root of tempRoots) rmSync(root, { recursive: true, force: true })
      }
      if (dockerGap !== null) return // fail-closed mode without Docker: before() already failed, nothing to reap
      const leaked = docker([
        'ps',
        '-aq',
        '--filter',
        `label=${runNamespace}=${fidelityRun}`,
      ]).stdout.trim()
      assert.equal(leaked, '', 'shared fidelity container removed on close')
      for (const root of tempRoots) assert.ok(!existsSync(root), `temp dir ${root} removed`)
    })

    test('check 1: uid 10001 reads every host-written /kovo-shared file under host umask 0077 (0 EACCES)', async () => {
      const files = ['repo-files.txt', 'repo-tree.md'].map(
        f => `${WORKER_SHARED_MOUNT_TARGET}/${f}`,
      )
      const r = await sh(
        `set -e; for f in ${[...files, bundlePath].join(' ')}; do cat "$f" >/dev/null; done; id -u`,
      )
      assert.equal(r.exitCode, 0, `container read of shared plane failed: ${JSON.stringify(r)}`)
      assert.equal(stdoutOf(r).trim(), WORKER_UID)
      const tree = await sh(`cat ${WORKER_SHARED_MOUNT_TARGET}/repo-files.txt`)
      assert.match(stdoutOf(tree), /src\/index\.ts/)
      const ro = await sh(`touch ${WORKER_SHARED_MOUNT_TARGET}/probe 2>&1; echo rc=$?`)
      assert.match(stdoutOf(ro), /rc=1/, '/kovo-shared stays read-only for the container')
    })

    test('check 1: container spill turn-<n>.txt (0600) and host spill call-1.txt coexist in /kovo-scratch/outputs', async () => {
      const big = await sh(`head -c 4096 /dev/zero | tr '\\0' 'x'; echo`, 1_024)
      assert.equal(big.exitCode, 0)
      assert.equal(big.truncated, true, `expected a spill: ${JSON.stringify(big)}`)
      const turnPath = big.outputPath
      assert.match(turnPath, /^\/kovo-scratch\/outputs\/turn-\d+\.txt$/)
      const mode = await sh(`stat -c '%a %u' ${turnPath}`)
      assert.equal(stdoutOf(mode).trim(), `600 ${WORKER_UID}`)

      // The workspace the coding swarm's WorkerScratch spills through, backed by the same live session container.
      const ws = {
        scratchDir,
        mountedAt: WORKER_SCRATCH_MOUNT_TARGET,
        shared: { hostDir: sharedDir, mountedAt: WORKER_SHARED_MOUNT_TARGET },
        sandbox: { execBash: (req: { command: string }) => sh(req.command) },
        release: async () => {},
      }
      const scratch = new WorkerScratch(scratchDir, ws)
      const outputs = join(scratchDir, 'outputs')
      const body = Buffer.from(`${'host-spill-canary '.repeat(200)}\n`)
      const spill = await withHardenedUmaskAsync(() =>
        spillOversizedOutput({
          buf: body,
          inlineMax: 256,
          path: join(outputs, 'call-1.txt'),
          shareDirs: [outputs],
          scratch,
        }),
      )
      assert.equal(spill.kind, 'written', `host spill refused: ${JSON.stringify(spill)}`)
      const back = await sh(`wc -c < ${WORKER_SCRATCH_MOUNT_TARGET}/outputs/call-1.txt`)
      assert.equal(
        back.exitCode,
        0,
        `container could not read the host spill: ${JSON.stringify(back)}`,
      )
      assert.equal(Number(stdoutOf(back).trim()), body.byteLength)
      assert.deepEqual(
        readdirSync(outputs).sort(),
        ['call-1.txt', turnPath.split('/').pop()].sort(),
      )
      assert.equal(
        statSync(join(outputs, 'call-1.txt')).mode & 0o007,
        0,
        'host spill never world-readable',
      )
    })

    test('check 1: a reply too long for one line reaches the host, and the session goes on', async () => {
      // JSON writes each zero byte as six characters, so the reply goes through a `/kovo-ipc` file.
      const long = await sh('head -c 30000 /dev/zero', 32_768)
      assert.equal(stdoutOf(long), '\0'.repeat(30_000))
      assert.equal(stdoutOf(await sh('echo alive')).trim(), 'alive')
    })

    test('check 2: worker toolchain parity as uid 10001 (no exit 127) and prompt-documented absences hold', async () => {
      const tools = [
        'node --version',
        'python3 --version',
        'rg --version',
        'jq --version',
        'git --version',
        'sg --version',
        'opengrep --version',
      ]
      const script = [
        'test "$(id -u)" = 10001 || { echo "uid=$(id -u)"; exit 90; }',
        ...tools.map(t => `${t} >/dev/null 2>&1 || { echo "FAIL rc=$? ${t}"; exit 91; }`),
        // swarm-floor.ts tells the model curl/wget are absent (exit 127) under --network none; keep that true.
        'for b in curl wget; do if command -v "$b" >/dev/null; then echo "UNEXPECTED $b"; exit 92; fi; done',
        'echo ok',
      ].join('\n')
      const r = await sh(script)
      assert.equal(r.exitCode, 0, `toolchain parity failed: ${JSON.stringify(r)}`)
      assert.equal(stdoutOf(r).trim(), 'ok')
    })

    test('check 3: an aborted worker session leaves no orphan container (reaped within 2s)', async () => {
      const run = `fidelity-abort-${randomUUID()}`
      const abortBackend = new LinuxWorkerBackend({ image: IMAGE, runId: run })
      const abort = new AbortController()
      const s = await abortBackend.openSession(randomUUID(), abort.signal)
      const listed = () =>
        docker(['ps', '-aq', '--filter', `label=${runNamespace}=${run}`]).stdout.trim()
      assert.notEqual(listed(), '', 'session container is running before the abort')
      assert.ok(s.shellExec)
      const pending = s.shellExec({ command: 'sleep 30', timeoutMs: 30_000 }, abort.signal)
      try {
        abort.abort(new Error('fidelity abort'))
        await assert.rejects(pending)
        // The abort alone (no explicit close) must reap the container: a crashed caller never reaches close().
        const deadline = Date.now() + 2_000
        while (listed() !== '' && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
      } finally {
        await s.close()
      }
      assert.equal(listed(), '', 'aborted session container still present after 2s')
    })

    test("check 4: a reviewer's container is wiped clean and serves the next command", async () => {
      const closeFailures: unknown[] = []
      const pool = createWorkerShellPool({
        ...{
          backend,
          assignmentId: randomUUID(),
          runId: fidelityRun,
          reposDir: SOURCE_REPO_DIR,
          capacity: 1,
        },
        onCloseFailed: error => void closeFailures.push(error),
        onSlowStart: () => undefined,
      })
      const counts: string[] = []
      const box = createAttorneySandbox(
        pool,
        name => void counts.push(name),
        failure => void counts.push(JSON.stringify(failure)),
      )
      const exec = (command: string) =>
        box.run(sharedDir, ac.signal, leased => leased.exec(command, 5_000))
      try {
        const wrote = await exec('mkdir -p /tmp/lead/a && echo left > /tmp/lead/a/b && ls -A /tmp')
        assert.equal(wrote.exitCode, 0, JSON.stringify(wrote))
        const next = await exec('ls -A /tmp /dev/shm')
        assert.equal(next.exitCode, 0, JSON.stringify(next))
        assert.doesNotMatch(next.stdout, /lead/)
        assert.deepEqual(counts, [], 'the wipe proved the container clean')
        assert.equal(pool.stats().created, 1, 'the second command reused the wiped container')
      } finally {
        await box.close()
      }
      assert.deepEqual(closeFailures, [])
    })

    test("check 5: the scan worker check of setup starts one real worker, with a scan's limits, and removes it", async () => {
      const run = `fidelity-ready-${randomUUID()}`
      const created: string[][] = []
      const dockerRunner: typeof dockerCliRunner = (args, signal, input) => {
        if (args[1] === 'create') created.push(args)
        return dockerCliRunner(args, signal, input)
      }
      const ready = new LinuxWorkerBackend({ image: IMAGE, runId: run, dockerRunner })
      const result = await startOneScanWorker(ready, dockerCliRunner, ac.signal)
      assert.deepEqual(result, { kind: 'started' })
      assert.equal(created.length, 1)
      for (const flag of ['--cpus', '--memory', '--pids-limit'])
        assert.ok(created[0]?.includes(flag), flag)
      const left = docker(['ps', '-aq', '--filter', `label=${runNamespace}=${run}`])
      assert.equal(left.stdout.trim(), '')
    })
  },
)

describe('merge-stream.sh docker boundary lane (real script, PATH-shim docker, stub suite)', () => {
  const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
  const GIT_ENV: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'fidelity-test',
    GIT_AUTHOR_EMAIL: 'fidelity@test.local',
    GIT_COMMITTER_NAME: 'fidelity-test',
    GIT_COMMITTER_EMAIL: 'fidelity@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const k of [
    'KOVO_STATE_DIR',
    'KOVO_MERGE_LOG_DIR',
    'KOVO_MERGE_STREAM_VERBOSE',
    'KOVO_GATE_FULL',
  ])
    delete GIT_ENV[k]
  delete GIT_ENV.KOVO_REQUIRE_DOCKER_TESTS

  function setup(t: TestContext) {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fidelity-ms-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repo = join(root, 'repo')
    const bin = join(root, 'bin')
    const state = join(root, 'state')
    mkdirSync(join(repo, 'tests'), { recursive: true })
    mkdirSync(join(repo, 'worker'))
    mkdirSync(bin)
    mkdirSync(state)
    const git = (...args: string[]) => {
      const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    // Stub suite: records the fail-closed env it ran under, exits with FIDELITY_STUB_RC.
    writeFileSync(
      join(repo, 'tests', 'docker-boundary-fidelity.test.ts'),
      "import { appendFileSync } from 'node:fs'\n" +
        'appendFileSync(process.env.FIDELITY_STUB_LOG!, `require=${process.env.KOVO_REQUIRE_DOCKER_TESTS}\\n`)\n' +
        "process.exit(Number(process.env.FIDELITY_STUB_RC ?? '0'))\n",
    )
    writeFileSync(join(repo, 'worker', 'Dockerfile'), 'FROM scratch\n')
    writeFileSync(join(repo, 'docker-compose.yml'), 'services: {}\n')
    writeFileSync(join(repo, 'README.md'), 'fixture\n')
    git('init', '-q', '-b', 'main')
    git('config', 'core.hooksPath', '/dev/null')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    for (const [branch, file] of [
      // Starts the boundary suite alone: what goes into the worker image starts the container reuse suite as well.
      ['feat/boundary', 'docker-compose.yml'],
      ['feat/docs', 'README.md'],
    ] as const) {
      git('checkout', '-q', '-b', branch, 'main')
      writeFileSync(join(repo, file), `${file} changed\n`)
      git('commit', '-q', '-am', `touch ${file}`)
    }
    git('checkout', '-q', 'main')
    // `image inspect -f <label>` prints FAKE_IMAGE_HASH (the image's kovo.worker.source_hash label).
    writeFileSync(
      join(bin, 'docker'),
      '#!/usr/bin/env bash\n' +
        '[[ "$1 $2 $3" == "image inspect -f" ]] && printf "%s\\n" "${FAKE_IMAGE_HASH:-}"\n' +
        'exit "${FAKE_DOCKER_RC:-0}"\n',
    )
    chmodSync(join(bin, 'docker'), 0o755)
    const stubLog = join(root, 'stub.log')
    const run = (refs: readonly string[], env: Record<string, string>) =>
      spawnSync(
        'bash',
        [
          MERGE_STREAM_SH,
          ...refs,
          '--base',
          'main',
          '--dry-run',
          '--verbose',
          '--gate-cmd',
          'true',
        ].concat([
          '--skip-ci-check',
          '--skip-kernel-review',
          '--no-warm-slot',
          '--merge-lock',
          'off',
          '--remote-gate',
          'local',
        ]),
        {
          cwd: repo,
          encoding: 'utf8',
          // No timer of its own: the runner stops a stuck file and calls it a timeout, not a failed assertion.
          env: {
            ...GIT_ENV,
            PATH: `${bin}:${GIT_ENV.PATH ?? ''}`,
            KOVO_GATE_STATE_DIR: state,
            KOVO_NO_REMOTE_SYNC: '1',
            // Hermetic: never read the host's live compute-pool registry (it may park `local`, and this lane
            // pins `--remote-gate local`).
            KOVO_POOL_OFF: '1',
            FIDELITY_STUB_LOG: stubLog,
            ...env,
          },
        },
      )
    const stubRuns = () => (existsSync(stubLog) ? readFileSync(stubLog, 'utf8') : '')
    // The merged tree's worker/ hash: an image labelled with it is fresh for the boundary branch.
    const freshHash = git('rev-parse', 'feat/boundary:worker')
    return { run, stubRuns, freshHash }
  }

  test('boundary diff on a Docker host runs the merged-tree suite fail-closed; a failing suite blocks the merge', t => {
    const s = setup(t)
    const red = s.run(['feat/boundary'], { FIDELITY_STUB_RC: '1', FAKE_IMAGE_HASH: s.freshHash })
    assert.notEqual(red.status, 0, red.stdout + red.stderr)
    assert.match(
      red.stdout + red.stderr,
      /merge-stream: GATE_FAILED .*docker landing suites \(tests\/docker-boundary-fidelity\.test\.ts\)/,
    )
    assert.match(red.stderr, /== merge-stream: docker boundary fidelity \(docker-compose\.yml\)/)
    assert.equal(s.stubRuns(), 'require=1\n')
    const green = s.run(['feat/boundary'], { FIDELITY_STUB_RC: '0', FAKE_IMAGE_HASH: s.freshHash })
    assert.equal(green.status, 0, green.stdout + green.stderr)
    assert.match(green.stdout, /merge-stream: PASS_DRY_RUN/)
    assert.equal(s.stubRuns(), 'require=1\nrequire=1\n')
    const train = s.run(['--train', 'feat/boundary'], {
      FIDELITY_STUB_RC: '1',
      FAKE_IMAGE_HASH: s.freshHash,
    })
    assert.notEqual(train.status, 0, train.stdout + train.stderr)
    assert.match(
      train.stderr,
      /TRAIN_GATE FAIL \[feat\/boundary\] \(docker boundary fidelity on merged range\)/,
    )
  })

  test('no Docker daemon is no verdict, a stale image a notice; a non-boundary diff never runs the suite', t => {
    const s = setup(t)
    // The pool is off here, so the suite has no node either: the landing waits, it never lands unchecked.
    const noDocker = s.run(['feat/boundary'], { FIDELITY_STUB_RC: '0', FAKE_DOCKER_RC: '1' })
    assert.equal(noDocker.status, 75, noDocker.stdout + noDocker.stderr)
    assert.match(noDocker.stdout + noDocker.stderr, /merge-stream: GATE_UNAVAILABLE/)
    assert.match(noDocker.stderr, /docker boundary fidelity \(docker-compose\.yml\) on a pool node/)
    assert.match(noDocker.stderr, /no Docker daemon on /)
    // A stale image (built from an older worker/ tree) attests nothing about the merged tree: notice, never a bounce.
    const stale = s.run(['feat/boundary'], {
      FIDELITY_STUB_RC: '1',
      FAKE_IMAGE_HASH: 'f'.repeat(40),
    })
    assert.equal(stale.status, 0, stale.stdout + stale.stderr)
    assert.match(
      stale.stderr,
      /notice — boundary diff \(docker-compose\.yml\) but kovo-worker:v4 is stale/,
    )
    const docs = s.run(['feat/docs'], { FIDELITY_STUB_RC: '1', FAKE_IMAGE_HASH: s.freshHash })
    assert.equal(docs.status, 0, docs.stdout + docs.stderr)
    assert.doesNotMatch(docs.stderr, /docker boundary fidelity/)
    assert.equal(s.stubRuns(), '', 'stub suite never ran')
  })
})

test('suite wall time stays inside the shift-left budget', () => {
  const elapsed = Date.now() - suiteStart
  checkPerfBudget({
    file: import.meta.filename,
    name: 'suite-wall',
    ms: elapsed,
    budgetMs: SUITE_BUDGET_MS,
  })
})
