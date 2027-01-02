/**
 * A conflict only in train-regenerated JSON (`scripts/kernel-manifest.json`, a GENERATED_JSON_REGISTRY `regen` row
 * with `baseReset: 'derived'`) is mechanical: the queued re-check never settles it CONFLICT_DEFERRED (no LLM orphan
 * repair DAG), and the landing compose (merge-train-generated-reset.mts) resets the row to base and emits the
 * regenerated file. A conflict mixing the manifest with any source file still defers. Both sides read the ONE
 * registry (merge-train-regen-registry.mts) through `isGeneratedJsonOnlyConflict` / `normalizeGeneratedTip`.
 *
 * Real processes: the real queued-recheck and generated-reset CLIs against a temp git repo. Synthetic fill: the temp
 * repo's `scripts/check-oxfmt-changed.mjs` is a pass-through stub (the re-check's static
 * batch runs the merged tree's own copies), and the manifest generator is a `KOVO_MANIFEST_REGEN_CMD` stub that
 * lists `src/server/kernel/*.ts`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import { KERNEL_MANIFEST_PATH } from '../scripts/lib/merge-train-regen-registry.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { enqueueBranch } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { readQueue } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { resolveKovoTmpDir } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-tmpdir.mjs')).href
)
const RECHECK = join(ROOT, 'scripts', 'lib', 'merge-train-queued-recheck.mts')
const RESET = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@kovo.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@kovo.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const KERNEL = 'src/server/kernel'
const manifest = (names: readonly string[]) =>
  `${JSON.stringify({ files: names.map(n => `${KERNEL}/${n}`) }, null, 2)}\n`
/** The stub generator: the manifest rebuilt from the merged tree's kernel sources (sorted). */
const GEN = [
  "const fs = require('node:fs')",
  `const files = fs.readdirSync(${JSON.stringify(KERNEL)}).filter(f => f.endsWith('.ts')).sort()`,
  `  .map(f => ${JSON.stringify(`${KERNEL}/`)} + f)`,
  `fs.writeFileSync(${JSON.stringify(KERNEL_MANIFEST_PATH)}, JSON.stringify({ files }, null, 2) + '\\n')`,
].join('\n')

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'kovo-qr-generated-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const { NODE_TEST_CONTEXT: _ctx, ...inherited } = process.env
  const env = {
    ...inherited,
    ...GIT_ENV,
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_MANIFEST_REGEN_CMD: JSON.stringify([process.execPath, '-e', GEN]),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [p, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'trunk')
  commit(
    {
      [KERNEL_MANIFEST_PATH]: manifest(['a.ts']),
      [`${KERNEL}/a.ts`]: 'export const a = 1\n',
      'scripts/check-oxfmt-changed.mjs':
        'process.stdin.resume().on("end", () => process.exit(0))\n',
    },
    'base',
  )
  return { repo, state, env, git, commit }
}

test('manifest-only conflict passes the queued re-check and compose emits the regenerated manifest', t => {
  const f = fixture(t)
  // agents/manifest-only: a new kernel file + its manifest row. agents/mixed: a manifest row + an edit to a.ts.
  f.git('switch', '-q', '-c', 'agents/manifest-only')
  const onlySha = f.commit(
    {
      [`${KERNEL}/x.ts`]: 'export const x = 1\n',
      [KERNEL_MANIFEST_PATH]: manifest(['a.ts', 'x.ts']),
    },
    'add x',
  )
  f.git('switch', '-q', '-c', 'agents/mixed', 'trunk')
  const mixedSha = f.commit(
    {
      [`${KERNEL}/a.ts`]: 'export const a = 2\n',
      [KERNEL_MANIFEST_PATH]: manifest(['a.ts', 'm.ts']),
    },
    'mixed',
  )
  // The landed sibling on trunk: another kernel file + its own manifest row, and its own edit to a.ts.
  f.git('switch', '-q', 'trunk')
  const base = f.commit(
    {
      [`${KERNEL}/y.ts`]: 'export const y = 1\n',
      [`${KERNEL}/a.ts`]: 'export const a = 3\n',
      [KERNEL_MANIFEST_PATH]: manifest(['a.ts', 'y.ts']),
    },
    'landed sibling',
  )

  const queue = join(f.state, 'queue.json')
  enqueueBranch({ branch: 'agents/manifest-only', sha: onlySha }, { file: queue, env: f.env })
  enqueueBranch({ branch: 'agents/mixed', sha: mixedSha }, { file: queue, env: f.env })
  const rc = spawnSync(
    process.execPath,
    ['--experimental-strip-types', RECHECK, '--repo', f.repo, '--base', 'trunk', '--queue', queue],
    { cwd: f.repo, encoding: 'utf8', env: f.env },
  )
  assert.equal(rc.status, 0, `queued-recheck: ${rc.stdout}\n${rc.stderr}`)
  const line = (b: string) => rc.stdout.split('\n').find(l => l.includes(` branch=${b} `)) ?? ''
  // (a) manifest-only: never deferred; the ticket stays queued for the train.
  assert.match(line('agents/manifest-only'), /^QUEUED_RECHECK CLEAN /, rc.stdout)
  // (b) manifest + a source conflict: still CONFLICT_DEFERRED, naming both paths.
  const mixed = line('agents/mixed')
  assert.match(
    mixed,
    new RegExp(`^QUEUED_RECHECK FAILED .* settled=${MERGE_STATUS.CONFLICT_DEFERRED}`),
  )
  assert.ok(mixed.includes(KERNEL_MANIFEST_PATH) && mixed.includes(`${KERNEL}/a.ts`), mixed)
  const states = Object.fromEntries(
    readQueue(queue).entries.map((e: { branch: string; state: string; status?: string }) => [
      e.branch,
      [e.state, e.status ?? null],
    ]),
  )
  assert.deepEqual(states['agents/manifest-only'], ['queued', null])
  assert.deepEqual(states['agents/mixed'], ['failed', MERGE_STATUS.CONFLICT_DEFERRED])

  // Compose: the composed tip carries the conflicted manifest (merge-tree's markers); the final normalization resets
  // it to base and emits the regenerated file.
  const mt = spawnSync(
    'git',
    ['merge-tree', '--write-tree', '--name-only', '--no-messages', base, onlySha],
    {
      cwd: f.repo,
      encoding: 'utf8',
      env: f.env,
    },
  )
  assert.equal(mt.status, 1, mt.stderr)
  const [tree, ...conflicted] = mt.stdout.trim().split('\n')
  assert.deepEqual(conflicted, [KERNEL_MANIFEST_PATH])
  const tip = f.git('commit-tree', tree!, '-p', base, '-p', onlySha, '-m', 'composed tip')
  const reset = spawnSync(
    process.execPath,
    [
      '--experimental-strip-types',
      RESET,
      '--repo',
      f.repo,
      '--base',
      base,
      '--tip',
      tip,
      '--branch',
      'agents/manifest-only',
    ],
    { cwd: f.repo, encoding: 'utf8', env: f.env },
  )
  assert.equal(reset.status, 0, `generated-reset: ${reset.stdout}\n${reset.stderr}`)
  const out = reset.stdout.trim()
  assert.notEqual(out, tip, reset.stderr)
  assert.equal(
    f.git('show', `${out}:${KERNEL_MANIFEST_PATH}`) + '\n',
    manifest(['a.ts', 'x.ts', 'y.ts']),
  )
  assert.match(reset.stderr, new RegExp(`GENERATED_RESET ${out} .*files=${KERNEL_MANIFEST_PATH}`))
})
