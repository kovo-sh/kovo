/**
 * CI <-> worker-gate static parity + merge-batch landing Rung-1 guard (<5s; temp repos, PATH shims, real processes):
 *   1. `run-static-checks.ts --resolve-ci-base` / `--require` (the single-source CI static-ratchet entry);
 *   2. run-fast-tests.sh quarantine-cap base: `main` -> `origin/main` -> fail closed (never HEAD vs HEAD);
 *   3. worker-gate.sh `--full`: reverify-v5.sh is retried without newgrp ONLY when newgrp cannot run;
 *   4. merge-batch.mjs pre-landing Docker boundary fidelity + `--integration` early Layer-1 (merge-stream parity);
 *   5. the merge-gate stamp runs inside the ref-update flock; a refused stamp is `stamp_failed`, base untouched.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO_ROOT, 'scripts/run-static-checks.ts')
const MERGE_BATCH = join(REPO_ROOT, 'scripts/merge-batch.mjs')
const mb = await import(pathToFileURL(MERGE_BATCH).href)
const { suiteStateEnv } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-state-dir.mts')).href
)

const GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'sl4-test',
  GIT_AUTHOR_EMAIL: 'sl4@test.local',
  GIT_COMMITTER_NAME: 'sl4-test',
  GIT_COMMITTER_EMAIL: 'sl4@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
delete GIT_ENV.NODE_TEST_CONTEXT
delete GIT_ENV.KOVO_GATE_BASE_REF
delete GIT_ENV.KOVO_CONTRACT_BASE
delete GIT_ENV.KOVO_MERGE_BATCH_GATE_CMD

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `sl4-6-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeRepo(t: TestContext, branch = 'main') {
  const repo = tempDir(t, 'repo')
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string): string => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', branch)
  return { repo, git, commit }
}

type RunResult = { code: number | null; out: string; stdout: string; stderr: string }

/**
 * Async child for every node/bash process under test (only ms-scale git plumbing stays spawnSync): a blocking spawn
 * pins the event loop, so `{ concurrency: true }` would silently run every test serially and the file's wall time
 * would be the SUM of ~40 node/bash children (the contended-gate >55s file timeout). The process group is torn
 * down by `t.after` (spawnDisposable), so a timed-out child never outlives its test.
 */
function run(
  t: TestContext,
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv = GIT_ENV,
): Promise<RunResult> {
  return new Promise((done, fail) => {
    const { child } = spawnDisposable(t, cmd, args, {
      cwd,
      env,
      timeout: 30_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout!.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr!.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    child.on('error', fail)
    child.on('close', code => done({ code, out: `${stdout}${stderr}`, stdout, stderr }))
  })
}

// Independent temp repos / state dirs per test + async children: every group really runs concurrently.
describe('CI gate parity + merge-batch landing guard', { concurrency: true }, () => {
  describe('single-source static runner: CI base + mandatory floor', { concurrency: true }, () => {
    test('--resolve-ci-base: event SHA, all-zero / pruned before -> HEAD~1, neither -> exit 2', async t => {
      const { repo, commit } = makeRepo(t)
      const c1 = commit({ 'a.txt': '1' }, 'c1')
      const c2 = commit({ 'a.txt': '2' }, 'c2')
      commit({ 'a.txt': '3' }, 'c3')
      const resolveBase = async (base: string) =>
        (await run(t, process.execPath, [RUNNER, '--resolve-ci-base', base], repo)).stdout
      const [byEvent, allZero, empty, pruned] = await Promise.all(
        [c1, '0'.repeat(40), '', 'deadbeef'.repeat(5)].map(resolveBase),
      )
      assert.equal(byEvent, `KOVO_GATE_BASE_REF=${c1}\n`)
      assert.equal(allZero, `KOVO_GATE_BASE_REF=${c2}\n`)
      assert.equal(empty, `KOVO_GATE_BASE_REF=${c2}\n`)
      assert.equal(pruned, `KOVO_GATE_BASE_REF=${c2}\n`)

      const lone = makeRepo(t)
      lone.commit({ 'a.txt': '1' }, 'root')
      const r = await run(
        t,
        process.execPath,
        [RUNNER, '--resolve-ci-base', '0'.repeat(40)],
        lone.repo,
      )
      assert.equal(r.code, 2, r.out)
      assert.equal(r.stdout, '', 'no base line may reach $GITHUB_ENV when resolution fails')
      assert.match(r.out, /cannot resolve a static-check base/)
    })

    test('--require fails closed (exit 2) when the registry stops declaring a mandatory check', async t => {
      const dir = tempDir(t, 'specs')
      mkdirSync(join(dir, 'scripts'))
      writeFileSync(join(dir, 'scripts/check-ok.mjs'), "console.log('ok-ran')\n")
      writeFileSync(
        join(dir, 'specs.tsv'),
        'ok check\tnode\tscripts/check-ok.mjs\t--base\tabc123\n',
      )
      const runner = (...req: string[]) =>
        run(
          t,
          process.execPath,
          [RUNNER, '--specs', 'specs.tsv', ...req.flatMap(r => ['--require', r])],
          dir,
        )
      const pass = await runner('node scripts/check-ok.mjs --base')
      assert.equal(pass.code, 0, pass.out)
      assert.match(pass.out, /ok-ran/)
      for (const missing of ['node scripts/check-ok.mjs --bas', 'node scripts/check-gone.ts']) {
        const r = await runner('node scripts/check-ok.mjs', missing)
        assert.equal(r.code, 2, r.out)
        assert.match(r.out, /--require: registry no longer declares/)
        assert.doesNotMatch(r.out, /ok-ran/, 'a broken floor must abort before any check runs')
      }
    })
  })

  describe('run-fast-tests.sh quarantine-cap base fallback', { concurrency: true }, () => {
    function fastTestRepo(t: TestContext) {
      const env = makeRepo(t, 'trunk')
      mkdirSync(join(env.repo, 'scripts', 'lib'), { recursive: true })
      for (const rel of [
        'scripts/run-fast-tests.sh',
        // run-fast-tests.sh startup selects (prefer-mise-node.sh) then asserts the mise.toml node pin.
        'scripts/lib/prefer-mise-node.sh',
        'scripts/lib/node-runtime-pin.mts',
        'mise.toml',
        'scripts/test-tiers.ts',
        // test-tiers.ts import closure (FLAKY-TESTS auto-quarantine rules).
        'scripts/lib/flaky-auto-quarantine.mts',
        'scripts/lib/kovo-tmpdir.mjs',
        'scripts/runtime-profile.ts',
        // runtime-profile.ts import closure (canonical kovo-paths scratch layout).
        'scripts/lib/kovo-paths.mts',
        'scripts/lib/pool-registry.mts',
        'scripts/lib/fast-test-sandbox-cleanup.mts',
        'scripts/lib/fast-test-file-stream.mts', // run-fast-tests.sh unit pool
        'scripts/lib/gate-file-manifest.mts', // run-fast-tests.sh GATE_FILE_PLAN / GATE_FILE_VERDICT
        'scripts/lib/dynamic-test-slots.mts', // run-fast-tests.sh auto-jobs live-headroom clamp
        'scripts/lib/pool-profiles.mjs',
      ]) {
        copyFileSync(join(REPO_ROOT, rel), join(env.repo, rel))
      }
      const quarantine = (cap: number) =>
        `${JSON.stringify({ version: 2, maxQuarantinedCases: cap, entries: [] })}\n`
      const first = env.commit(
        {
          'package.json': '{"type":"module"}\n',
          'tests/QUARANTINE.json': quarantine(0),
          'tests/a.test.ts': "import test from 'node:test'\ntest('a', () => {})\n",
        },
        'base',
      )
      const check = () =>
        run(
          t,
          'bash',
          ['scripts/run-fast-tests.sh', '--check-only', '--quarantine', 'tests/QUARANTINE.json'],
          env.repo,
        )
      return { ...env, first, quarantine, check }
    }
    const BASE_ERR =
      /cannot resolve a quarantine-cap base \(neither 'main' nor 'origin\/main' is a commit\)/

    test('neither main nor origin/main -> fail closed instead of comparing HEAD to itself', async t => {
      const r = await fastTestRepo(t).check()
      assert.equal(r.code, 1, r.out)
      assert.match(r.out, BASE_ERR)
    })

    test('origin/main only (GitHub Actions checkout) still catches a cap that grew on the branch', async t => {
      const env = fastTestRepo(t)
      env.git('update-ref', 'refs/remotes/origin/main', env.first)
      env.commit(
        { 'tests/QUARANTINE.json': env.quarantine(12) },
        'grow cap past the tooling ceiling',
      )
      const r = await env.check()
      assert.doesNotMatch(r.out, BASE_ERR)
      assert.match(r.out, /quarantine cap grew \(12 > 0 on origin\/main\)/)
    })

    test('a local main is preferred and satisfies the base requirement', async t => {
      const env = fastTestRepo(t)
      env.git('branch', 'main', env.first)
      env.commit(
        { 'tests/QUARANTINE.json': env.quarantine(11) },
        'grow cap past the tooling ceiling',
      )
      const r = await env.check()
      assert.doesNotMatch(r.out, BASE_ERR)
      assert.match(r.out, /quarantine cap grew \(11 > 0 on main\)/)
    })
  })

  describe(
    'worker-gate.sh --full: newgrp fallback only when newgrp cannot run',
    { concurrency: true },
    () => {
      const gateSrc = readFileSync(join(REPO_ROOT, 'scripts/worker-gate.sh'), 'utf8')
      const fn = gateSrc.match(/^run_full_release_gate\(\) \{[\s\S]*?^\}$/m)?.[0]
      const bash = spawnSync('bash', ['-c', 'command -v bash'], { encoding: 'utf8' }).stdout.trim()

      async function fullGate(t: TestContext, newgrp: 'missing' | number, reverifyRc: number) {
        assert.ok(fn, 'worker-gate.sh must define run_full_release_gate()')
        const root = tempDir(t, 'full')
        const bin = join(root, 'bin')
        mkdirSync(join(root, 'docs'), { recursive: true })
        mkdirSync(bin)
        const calls = join(root, 'calls.log')
        writeFileSync(
          join(root, 'docs/reverify-v5.sh'),
          `echo "reverify $*" >> '${calls}'\nexit ${reverifyRc}\n`,
        )
        symlinkSync(bash, join(bin, 'bash'))
        if (newgrp !== 'missing') {
          // `newgrp docker -c <cmd>`: rc 126/127 simulates an unexecutable newgrp; 0 runs <cmd> like the real one.
          const body =
            newgrp === 0
              ? `echo "newgrp $1" >> '${calls}'\nexec bash -c "$3"\n`
              : `exit ${newgrp}\n`
          writeFileSync(join(bin, 'newgrp'), `#!${bash}\n${body}`)
          chmodSync(join(bin, 'newgrp'), 0o755)
        }
        const script = `${fn}\nROOT='${root}'; cd "$ROOT"; run_full_release_gate; echo "rc=$?"`
        const r = await run(t, bash, ['-c', script], root, { PATH: bin, HOME: root })
        let log = ''
        try {
          log = readFileSync(calls, 'utf8')
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        }
        return {
          rc: Number(/rc=(\d+)/.exec(r.stdout)?.[1]),
          calls: log.trim().split('\n').filter(Boolean),
          stderr: r.stderr,
        }
      }

      test('a real reverify failure under newgrp is final (exactly one run, no retry)', async t => {
        const r = await fullGate(t, 0, 1)
        assert.equal(r.rc, 1)
        assert.deepEqual(r.calls, ['newgrp docker', 'reverify --full'])
      })

      test('newgrp exit 126/127 or absent -> one direct run whose rc is the verdict', async t => {
        const cases = ([126, 127, 'missing'] as const).flatMap(newgrp =>
          [0, 3].map(reverifyRc => ({ newgrp, reverifyRc })),
        )
        const runs = await Promise.all(cases.map(c => fullGate(t, c.newgrp, c.reverifyRc)))
        for (const [i, { newgrp, reverifyRc }] of cases.entries()) {
          const r = runs[i]!
          assert.equal(r.rc, reverifyRc, `newgrp=${newgrp}`)
          assert.deepEqual(r.calls, ['reverify --full'], `newgrp=${newgrp}`)
          assert.match(r.stderr, /newgrp unavailable/)
        }
      })

      test('the --full phase consumes the function rc (no inline retry left behind)', () => {
        assert.match(gateSrc, /run_full_release_gate \|\| full_rc=\$\?/)
        assert.equal((gateSrc.match(/bash docs\/reverify-v5\.sh --full/g) ?? []).length, 2)
      })
    },
  )

  describe(
    'merge-batch landing parity + flock-held merge-gate stamp',
    { concurrency: true },
    () => {
      function batchRepo(t: TestContext) {
        const env = makeRepo(t)
        // The real (fail-closed) kernel review lane runs on every branch: ship the kernel manifest it reads.
        const manifest = readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')
        const base = {
          'README.md': 'base\n',
          'package.json': '{"type":"module"}\n',
          'worker/agent.txt': 'v1\n',
        }
        env.commit({ ...base, 'scripts/kernel-manifest.json': manifest }, 'base')
        const stateDir = tempDir(t, 'state')
        const shim = tempDir(t, 'shim')
        const batch = async (
          branches: string[],
          extraEnv: NodeJS.ProcessEnv = {},
          flags: string[] = [],
        ) => {
          const r = await run(
            t,
            process.execPath,
            [
              MERGE_BATCH,
              ...branches,
              '--remote-gate',
              'off',
              '--no-opus-review',
              '--json',
              ...flags,
            ],
            env.repo,
            {
              ...GIT_ENV,
              // Own state root (queue dir / landing bus / flake ledger): never the gate sandbox's shared KOVO_STATE_DIR.
              ...suiteStateEnv(stateDir),
              KOVO_MERGE_BATCH_GATE_CMD: 'true',
              KOVO_GATE_STATE_DIR: stateDir,
              ...extraEnv,
            },
          )
          const line = r.stdout.trim().split('\n').pop() ?? ''
          assert.ok(line.startsWith('{'), `merge-batch printed no JSON summary: ${r.out}`)
          return {
            code: r.code,
            out: r.out,
            summary: JSON.parse(line) as {
              results: { branch: string; status: string; note: string }[]
            },
          }
        }
        /** PATH shim: a Docker daemon whose kovo-worker:v4 image was built from `workerTree`. */
        const dockerShim = (workerTree: string) => {
          writeFileSync(
            join(shim, 'docker'),
            `#!/usr/bin/env bash\ncase "$*" in *"-f "*) echo '${workerTree}';; esac\nexit 0\n`,
          )
          chmodSync(join(shim, 'docker'), 0o755)
          return { PATH: `${shim}:${process.env.PATH}` }
        }
        return { ...env, batch, dockerShim }
      }
      const fidelityTest = (pass: boolean) =>
        `import test from 'node:test'\ntest('fidelity', () => { if (${!pass}) throw new Error('boundary drift') })\n`

      test('a failing Docker boundary fidelity suite blocks the landing (base untouched)', async t => {
        const env = batchRepo(t)
        const before = env.git('rev-parse', 'main')
        env.git('checkout', '-q', '-b', 'feat')
        env.commit(
          {
            'worker/agent.txt': 'v2\n',
            'tests/docker-boundary-fidelity.test.ts': fidelityTest(false),
          },
          'boundary',
        )
        const worker = env.git('rev-parse', 'feat:worker')
        env.git('checkout', '-q', 'main')
        const r = await env.batch(['feat'], env.dockerShim(worker))
        assert.equal(r.code, 1, r.out)
        assert.equal(r.summary.results[0]!.status, 'GATE_FAILED', r.out)
        assert.match(
          r.summary.results[0]!.note,
          /docker boundary fidelity \(tests\/docker-boundary-fidelity\.test\.ts\) exited/,
        )
        assert.equal(env.git('rev-parse', 'main'), before)
      })

      test('a passing fidelity suite lands with the merge-gate PASS stamp', async t => {
        const env = batchRepo(t)
        env.git('checkout', '-q', '-b', 'feat')
        const tip = env.commit(
          {
            'worker/agent.txt': 'v2\n',
            'tests/docker-boundary-fidelity.test.ts': fidelityTest(true),
          },
          'ok',
        )
        const worker = env.git('rev-parse', 'feat:worker')
        env.git('checkout', '-q', 'main')
        const r = await env.batch(['feat'], env.dockerShim(worker))
        assert.equal(r.summary.results[0]!.status, 'MERGED', r.out)
        assert.equal(env.git('rev-parse', 'main'), tip)
        assert.match(
          env.git('notes', '--ref=refs/notes/merge-gate', 'show', tip),
          /^merge-gate: PASS [0-9a-f]{64} [0-9a-f]{40}$/,
        )
      })

      // pmr-7c1016ce2d1c: the batch landing evals run_docker_fidelity in `bash -c` (BASH_SOURCE=main); it must
      // still select the pinned node, never silently run the suite on the PATH (distro) node.
      test('batch-mode fidelity suite runs on the mise-pinned node (prefer_mise_node wired)', async t => {
        const env = batchRepo(t)
        const pinned = tempDir(t, 'pinned-node')
        const offPin = tempDir(t, 'off-pin-node')
        writeFileSync(
          join(pinned, 'node'),
          `#!/usr/bin/env bash\nexport KOVO_TEST_PINNED_NODE=1\nexec '${process.execPath}' "$@"\n`,
        )
        // Off-pin PATH node: `node-runtime-pin.mts --select` answers with the fake pinned install's bin dir.
        writeFileSync(
          join(offPin, 'node'),
          `#!/usr/bin/env bash\nif [[ "\${1:-}" == *node-runtime-pin.mts && "\${2:-}" == --select ]]; then\n` +
            `  echo '${pinned}'; exit 0\nfi\nexec '${process.execPath}' "$@"\n`,
        )
        chmodSync(join(pinned, 'node'), 0o755)
        chmodSync(join(offPin, 'node'), 0o755)
        env.git('checkout', '-q', '-b', 'feat')
        const tip = env.commit(
          {
            'worker/agent.txt': 'v2\n',
            'tests/docker-boundary-fidelity.test.ts':
              "import test from 'node:test'\ntest('fidelity', () => {\n" +
              "  if (process.env.KOVO_TEST_PINNED_NODE !== '1') throw new Error('ran on the off-pin node')\n})\n",
          },
          'pinned',
        )
        const worker = env.git('rev-parse', 'feat:worker')
        env.git('checkout', '-q', 'main')
        const r = await env.batch(['feat'], { PATH: `${offPin}:${env.dockerShim(worker).PATH}` })
        assert.equal(r.summary.results[0]!.status, 'MERGED', r.out)
        assert.equal(env.git('rev-parse', 'main'), tip)
        assert.doesNotMatch(
          r.out,
          /prefer_mise_node: command not found|prefer-mise-node\.sh: No such file/,
        )
      })

      test('--integration runs the early Layer-1 flip gate on an engine diff before landing', async t => {
        const env = batchRepo(t)
        const before = env.git('rev-parse', 'main')
        env.git('checkout', '-q', '-b', 'feat')
        env.commit(
          {
            'src/server/engine/x.ts': 'export const x = 1\n',
            'scripts/verify-flip-gates.sh': 'echo layer1 "$@"\nexit 9\n',
          },
          'engine',
        )
        env.git('checkout', '-q', 'main')
        const blocked = await env.batch(['feat'], {}, ['--integration'])
        assert.equal(blocked.summary.results[0]!.status, 'GATE_FAILED', blocked.out)
        assert.match(
          blocked.summary.results[0]!.note,
          /early Layer-1 flip gate \(verify-flip-gates\.sh --layer1\) exited 9/,
        )
        assert.equal(env.git('rev-parse', 'main'), before)
        // An ordinary (non-integration, non-cutover) merge of the same diff never runs Layer 1.
        const landed = await env.batch(['feat'])
        assert.equal(landed.summary.results[0]!.status, 'MERGED', landed.out)
      })

      test('a concurrent merge-gate note writer -> FF_FAILED stamp_failed, base never moves', t => {
        const env = batchRepo(t)
        const before = env.git('rev-parse', 'main')
        env.git('checkout', '-q', '-b', 'feat')
        const tip = env.commit({ 'b.txt': 'b\n' }, 'feat')
        env.git('checkout', '-q', 'main')
        const notesLock = join(env.repo, '.git/refs/notes/merge-gate.lock')
        mkdirSync(dirname(notesLock), { recursive: true })
        writeFileSync(notesLock, '') // another writer mid-transaction on refs/notes/merge-gate
        const raced = mb.fastForward(env.repo, 'main', before, tip, 'feat')
        assert.equal(raced.ok, false)
        assert.equal(raced.status, 'FF_FAILED')
        assert.match(raced.reason, /^stamp_failed: .*; main untouched$/)
        assert.equal(env.git('rev-parse', 'main'), before)
        rmSync(notesLock)
        assert.deepEqual(mb.fastForward(env.repo, 'main', before, tip, 'feat'), { ok: true })
        assert.equal(env.git('rev-parse', 'main'), tip)
        assert.match(
          env.git('notes', '--ref=refs/notes/merge-gate', 'show', tip),
          /^merge-gate: PASS [0-9a-f]{64} [0-9a-f]{40}$/,
        )
      })
    },
  )
})
