/**
 * Orphan sweep, cutover-shaped streams: the repair brief of a `-cutover` stream carries a `## Deliverable Check` the
 * real brief lint (`scripts/check-worker-brief.mjs --require-deliverable-check`) admits, copied verbatim from the
 * original brief when a live dispatcher's job list names it, else built from the branch's own changed paths. A ticket
 * whose stream has a live newer `-rN` rebuild is skipped and logged once across sweeps.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseDeliverableCheck } from '../scripts/lib/cutover-manifest-check.mts'
import type { ProcessRow } from '../scripts/lib/merge-train-dispatch-owners.mts'
import type { DispatchLaunch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { orphanDispatchManifest } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'
import {
  appendLedger,
  ledgerPath,
  type LedgerRecord,
} from '../scripts/lib/post-merge-review-ledger.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const LINT = new URL('../scripts/check-worker-brief.mjs', import.meta.url).pathname
const STREAM = 'app-cutover-real-r2'
const BRANCH = `agents/${STREAM}`
const ORIGINAL_CHECK = [
  '## Deliverable Check',
  '',
  '```json',
  '{ "must_exist": [{ "kind": "export", "file": "src/new.ts", "name": "next" }],',
  '  "must_not_exist": [{ "kind": "file", "path": "src/old.ts" }] }',
  '```',
].join('\n')

/** `gateLog`: the ticket failed its landing gate with this log, instead of a static collision. */
function fixture(
  t: TestContext,
  claimedP0s: readonly string[] = [],
  gateLog: string | null = null,
  globs: readonly string[] = ['src/**'],
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orphan-cutover-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Cutover fixture',
    GIT_AUTHOR_EMAIL: 'cutover@example.test',
    GIT_COMMITTER_NAME: 'Cutover fixture',
    GIT_COMMITTER_EMAIL: 'cutover@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'src/old.ts'), 'export const old = 1\n')
  writeFileSync(join(repo, 'src/keep.ts'), 'export const keep = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  git('rm', '-q', 'src/old.ts')
  writeFileSync(join(repo, 'src/new.ts'), 'export const next = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'cutover')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const lease = { kind: 'owner', globs, allowLedgers: false }
  q.enqueueBranch({ branch: BRANCH, sha, stream: STREAM, lease, claimedP0s }, { file, env })
  const ticket = () =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  const verdict =
    gateLog === null
      ? { status: 'STATIC_COLLISION', reason: 'collision' }
      : { status: 'GATE_FAILED', reason: 'gate failed' }
  q.markFailed(BRANCH, sha, { file, mainSha: base, ...verdict })
  if (gateLog !== null) {
    const logPath = join(root, 'gate.log')
    writeFileSync(logPath, gateLog)
    q.withQueue(file, (doc: { entries: object[] }) => Object.assign(doc.entries[0], { logPath }))
  }

  const launches: DispatchLaunch[] = []
  const says: string[] = []
  const sweep = (table: readonly ProcessRow[]) =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => table,
      acquireClaim: () => ({ release: () => {}, handOff: spawn => spawn() }),
      kernelDiff: () => [],
      spawnDispatch: launch => (launches.push(launch), 9000 + launches.length),
    })
  /** The repair brief the launched dispatch's one-node DAG names. */
  const brief = (launch: DispatchLaunch) => {
    const manifest = JSON.parse(readFileSync(launch.args[1], 'utf8'))
    assert.equal(manifest.jobs[0].stream, STREAM)
    return manifest.jobs[0].promptFile as string
  }
  return { root, state, sweep, launches, says, brief, ticket }
}

const lint = (promptFile: string) =>
  spawnSync(process.execPath, [LINT, promptFile, '--require-deliverable-check', '--json'], {
    encoding: 'utf8',
  })
const dispatcher = (pid: number, cwd: string, ...args: string[]): ProcessRow => ({
  pid,
  ppid: 1,
  argv: [process.execPath, '/opt/kovo/scripts/kovo-dispatch.mjs', ...args],
  cwd,
})

test('a -cutover repair brief carries a branch-path Deliverable Check the brief lint admits', t => {
  const f = fixture(t)
  const jobs = f.sweep([])
  assert.equal(jobs.length, 1, f.says.join('\n'))
  const promptFile = f.brief(f.launches[0])
  const text = readFileSync(promptFile, 'utf8')
  const parsed = parseDeliverableCheck(text)
  assert.equal(parsed.kind, 'present')
  if (parsed.kind !== 'present') return
  assert.deepEqual(parsed.manifest, {
    must_exist: [{ kind: 'file', path: 'src/new.ts' }],
    must_not_exist: [{ kind: 'file', path: 'src/old.ts' }],
    exit_commands: [],
  })
  const ok = lint(promptFile)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)

  // Negative control: the same brief without its section is rejected deliverable-check-required.
  const bare = join(f.root, 'bare.md')
  writeFileSync(bare, text.slice(0, text.indexOf('## Deliverable Check')))
  const rejected = lint(bare)
  assert.equal(rejected.status, 1)
  assert.match(rejected.stdout, /deliverable-check-required/)
})

test('a lease that names a kernel file keeps the kernel flag before the branch touches one', t => {
  const f = fixture(t, [], null, ['src/**', 'src/server/kernel/rule.ts'])
  assert.equal(f.sweep([]).length, 1, f.says.join('\n'))
  const { args } = f.launches[0]!
  assert.ok(args.includes('--kernel-review'))
  assert.equal(JSON.parse(readFileSync(args[1]!, 'utf8')).jobs[0].allowKernel, true)
  const plain = fixture(t)
  plain.sweep([])
  assert.ok(!plain.launches[0]!.args.includes('--kernel-review'))
})

test("the original brief's Deliverable Check is copied verbatim from a live dispatcher's job list", t => {
  const f = fixture(t)
  const dag = join(f.root, 'wave')
  mkdirSync(dag)
  writeFileSync(
    join(dag, 'orig.md'),
    `# Cut over\n\nDo it.\n\n${ORIGINAL_CHECK}\n\n## Exit\n- done\n`,
  )
  writeFileSync(
    join(dag, 'wave.dag.json'),
    JSON.stringify({ jobs: [{ stream: STREAM, promptFile: 'orig.md' }] }),
  )
  const jobs = f.sweep([dispatcher(4242, f.root, '--dag', 'wave/wave.dag.json')])
  assert.equal(jobs.length, 1, f.says.join('\n'))
  const promptFile = f.brief(f.launches[0])
  const text = readFileSync(promptFile, 'utf8')
  assert.ok(text.includes(`${ORIGINAL_CHECK}\n`), text)
  assert.ok(!text.includes('## Exit'), 'only the Deliverable Check section is copied')
  const ok = lint(promptFile)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
})

test('a ticket with a live -r4 rebuild dispatcher is skipped and logged once across sweeps', t => {
  const f = fixture(t)
  const rebuild = [dispatcher(5151, f.root, '--stream', 'app-cutover-real-r4')]
  assert.deepEqual(f.sweep(rebuild), [])
  assert.deepEqual(f.sweep(rebuild), [])
  assert.equal(f.launches.length, 0)
  const skipped = f.says.filter(l => l.includes('ORPHAN_REPAIR_SKIPPED'))
  assert.deepEqual(skipped, [
    `merge-train: ORPHAN_REPAIR_SKIPPED reason=rebuild_live stream=${STREAM} rebuild=app-cutover-real-r4`,
  ])

  // Control: an OLDER generation (-r1) is no rebuild of -r2, so the repair dispatches.
  assert.equal(f.sweep([dispatcher(5152, f.root, '--stream', 'app-cutover-real-r1')]).length, 1)
})

test('a non-kernel orphan repair omits model; a kernel one pins opus with allowKernel', () => {
  const base = {
    stream: 's',
    promptFile: '/p.md',
    bounded: false,
    lease: null,
    mergePriority: 'normal' as never,
    criticalReason: null,
    openP0: null,
    joinHead: null,
  }
  const [plain] = orphanDispatchManifest({ ...base, kernel: false }).jobs
  assert.equal('model' in plain, false)
  assert.equal('allowKernel' in plain, false)
  const [kern] = orphanDispatchManifest({ ...base, kernel: true }).jobs
  assert.equal((kern as { model?: string }).model, 'opus')
  assert.equal((kern as { allowKernel?: boolean }).allowKernel, true)
})

test('the repair of an open post-merge P0 fix names its repeat-patch exemption; a review id alone never does', t => {
  const finding = (status: 'open' | 'overridden'): LedgerRecord => ({
    kind: 'finding',
    id: 'pmr-1',
    reviewId: 'rv-1',
    severity: 'P0',
    ruleId: 'R1',
    file: 'src/new.ts',
    line: 1,
    edge: null,
    proof: 'synthetic',
    branch: null,
    blame: 'synthetic',
    landed: [],
    base: 'a',
    head: 'b',
    status,
    ts: '2026-12-26T02:00:00.000Z',
  })
  const exemption = (claimed: readonly string[], status: 'open' | 'overridden') => {
    const f = fixture(t, claimed)
    appendLedger(ledgerPath(f.state), [finding(status)])
    assert.equal(f.sweep([]).length, 1, f.says.join('\n'))
    const [job] = JSON.parse(readFileSync(f.launches[0].args[1], 'utf8')).jobs
    return [job.emergency, job.emergencyRef]
  }
  assert.deepEqual(exemption(['rv-1', 'pmr-1'], 'open'), ['post-merge-p0', 'pmr-1'])
  assert.deepEqual(exemption(['pmr-1'], 'overridden'), [undefined, undefined])
  assert.deepEqual(exemption(['rv-1'], 'open'), [undefined, undefined])
})

test('a sweep that meets a red-main lock defers the repair: the same head is repaired once main is green', t => {
  const f = fixture(
    t,
    [],
    '  FAIL tests/new.test.ts (1 unlisted / 2 cases)\n    - [unlisted] a case (12ms)\n',
  )
  const lock = join(f.state, 'main-red.lock')
  writeFileSync(lock, '{}\n')
  assert.deepEqual(f.sweep([]), [])
  assert.ok(
    f.says.includes(`merge-train: ORPHAN_REPAIR_DEFERRED branch=${BRANCH} reason=red_main_lock`),
    f.says.join('\n'),
  )
  const held = f.ticket()
  assert.deepEqual(
    [held.orphanRepairEscalation, held.orphanRepairPendingSha],
    [undefined, undefined],
  )
  rmSync(lock)
  assert.equal(f.sweep([]).length, 1, f.says.join('\n'))
})
