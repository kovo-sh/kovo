/**
 * Enqueue + generated-JSON conflict regen with `local` disabled in the compute-pool registry: every regen
 * row and every registry check (the former merge-host rows included) routes through post-job-remote-offload.mts, so
 * with no placeable remote nothing runs on this host. The enqueue autofix never regenerates (the train is the one
 * regen path: `result=clean`, branch untouched) and the conflict CLI fails closed (worktree reset to base). Real
 * processes outside the `node --test` context (which would force the local `test_context` route): the actual
 * `merge-train-queue.mjs enqueue` and `merge-train-manifest-conflict.mts` CLIs drive the real pool-scheduler.mjs over
 * an ssh shim reporting a saturated pool; stub generators drop a marker file if they ever run.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generatedJsonRegenCommands } from '../scripts/lib/merge-train-manifest-conflict.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { probeFixture, SATURATED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PENDING = 'scripts/evidence-view-pending.json'
const MANIFEST = 'scripts/kernel-manifest.json'
const LOCAL_DISABLED_POOL = JSON.stringify({
  nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'],
})
/** Pool probes come from KOVO_POOL_PROBE_FIXTURE (a saturated node); any ssh use fails loudly. */
const SSH_SHIM = `#!/usr/bin/env bash
echo "unexpected ssh: $*" >&2; exit 99
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-autofix-ld-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const marker = join(root, 'ran-locally')
  for (const d of ['bin', 'state', 'tmp', repo]) mkdirSync(join(root, d), { recursive: true })
  writeFileSync(join(root, 'bin', 'ssh'), SSH_SHIM)
  chmodSync(join(root, 'bin', 'ssh'), 0o755)
  // A stub tool: appends its name to the marker, then (regen) writes `file`. It must never run on this host.
  const stub = (name: string, file = '') =>
    JSON.stringify([
      process.execPath,
      '-e',
      `const fs = require('fs'); fs.appendFileSync(${JSON.stringify(marker)}, '${name}\\n');` +
        (file ? `fs.writeFileSync(${JSON.stringify(file)}, '[]\\n')` : ''),
    ])
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: seedThisHostTrainRecord(join(root, 'state')),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: LOCAL_DISABLED_POOL,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ 'kovo-worker-1': SATURATED_PROBE }),
    KOVO_SSH_BIN: join(root, 'bin', 'ssh'),
    KOVO_SCP_BIN: join(root, 'bin', 'ssh'),
    KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_NO_FLAKE_RETRY: '1',
    CI: '',
    KOVO_POOL_OFF: '',
    KOVO_MANIFEST_REGEN_CMD: stub('manifest-regen', MANIFEST),
    KOVO_MANIFEST_CHECK_CMD: stub('manifest-check'),
    KOVO_MANIFEST_PENDING_REGEN_CMD: stub('pending-regen', PENDING),
    KOVO_MANIFEST_PENDING_CHECK_CMD: stub('pending-check'),
    KOVO_MANIFEST_REVIEW_CMD: stub('review'),
  }
  // Outside the node --test context: a child that inherited it would take the local `test_context` route.
  delete env.NODE_TEST_CONTEXT
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'w')
    return git(repo, 'rev-parse', 'HEAD')
  }
  git(root, 'init', '-q', '-b', 'main', repo)
  commit({ [MANIFEST]: '{"files":[]}\n', [PENDING]: '["a"]\n', 'README.md': 'r\n' })
  const run = (argv: string[]) =>
    spawnSync(process.execPath, argv, { cwd: repo, env, encoding: 'utf8', timeout: 60_000 })
  const ranLocally = () => existsSync(marker)
  return { repo, env, git, commit, run, ranLocally }
}

describe('enqueue with local disabled (real merge-train-queue.mjs enqueue)', () => {
  it('a stale regen row never regenerates at enqueue: no bot commit, ref unmoved, nothing ran locally', t => {
    const f = fixture(t)
    f.git(f.repo, 'checkout', '-q', '-b', 'agents/stale')
    const tip = f.commit({ [PENDING]: '["a","stale"]\n' })
    f.git(f.repo, 'checkout', '-q', 'main')
    const script = join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')
    const r = f.run([script, 'enqueue', '--branch', 'agents/stale', '--repo', f.repo])
    const out = `${r.stderr}${r.stdout}`
    assert.equal(r.signal, null, `enqueue did not finish: ${out}`)
    assert.match(out, /ENQUEUE_AUTOFIX branch=agents\/stale result=clean sha=\w{12}$/m)
    assert.doesNotMatch(out, /ENQUEUE_AUTOFIX_SKIP|ENQUEUE_AUTOFIX_GROWTH_DROPPED/)
    assert.equal(f.ranLocally(), false, 'the regen generator never ran on this host')
    assert.equal(f.git(f.repo, 'rev-parse', 'agents/stale'), tip, 'no bot commit, ref unmoved')
  })
})

describe('generated-JSON conflict with local disabled (real merge-train-manifest-conflict.mts CLI)', () => {
  it('a former merge-host row regen is unplaced: infra exit 75 (no conflict verdict), worktree reset to base, nothing ran locally', t => {
    const f = fixture(t)
    f.git(f.repo, 'checkout', '-q', '-b', 'agents/side')
    f.commit({ [PENDING]: '["side"]\n' })
    f.git(f.repo, 'checkout', '-q', 'main')
    const base = f.commit({ [PENDING]: '["main"]\n' })
    const merge = spawnSync('git', ['-C', f.repo, 'merge', '--no-ff', '-q', 'agents/side'], {
      encoding: 'utf8',
      env: f.env,
    })
    assert.notEqual(merge.status, 0, 'the pending list conflicts')
    assert.equal(f.git(f.repo, 'diff', '--name-only', '--diff-filter=U'), PENDING)
    const cli = join(REPO_ROOT, 'scripts/lib/merge-train-manifest-conflict.mts')
    const args = ['--worktree', f.repo, '--base', base, '--branch', 'agents/side']
    const r = f.run(['--experimental-strip-types', cli, ...args, '--deps-source', REPO_ROOT])
    assert.equal(r.status, 75, `${r.stderr}${r.stdout}`) // unplaced = infra_fault (INFRA_FAULT_EXIT)
    assert.match(r.stderr, /reason=local_disabled_unplaced \(pick: /)
    assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED agents\/side \(resolve .*not offloaded/)
    assert.equal(
      f.ranLocally(),
      false,
      'the regen never ran here; the rejected merge never reached the review',
    )
    assert.equal(f.git(f.repo, 'rev-parse', 'HEAD'), base)
    assert.equal(f.git(f.repo, 'status', '--porcelain'), '', 'worktree reset to base')
  })
})

describe('registry routing', () => {
  it('every regen row keeps its post-job host through generatedJsonRegenCommands', () => {
    const rows = generatedJsonRegenCommands({})
    assert.ok(rows.length >= 4)
    for (const row of rows) {
      assert.equal(row.host.jobKind, 'merge-train-check', row.path)
      assert.deepEqual(row.host.writes, [row.path], `${row.path} copies its regenerated file back`)
    }
  })
})
