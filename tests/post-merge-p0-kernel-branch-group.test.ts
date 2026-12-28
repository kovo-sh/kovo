/**
 * Kernel P0s one review files against one branch are one fix stream (infra-64fd427a60).
 *
 * The production dispatch pass (`dispatchOpenP0s`) on a throwaway repo whose `scripts/kovo-dispatch.mjs` is a fake that
 * prints the start marker: the claim, the brief, the DAG lease, the detached supervisor process and the ledger rows
 * are the real ones.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { dispatchOpenP0s } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { groupP0s } from '../scripts/lib/post-merge-p0-group.mts'
import { sameKernelBranchIn } from '../scripts/lib/post-merge-p0-kernel.mts'
import {
  formatInboxMarker,
  parseSteerLine,
  writeDispatchedRecord,
} from '../scripts/lib/worker-inbox.mts'
import {
  type FindingRecord,
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'

const { enqueueBranch, queuePath } = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
} as {
  enqueueBranch(t: { branch: string; sha: string }, o: { file: string }): unknown
  queuePath(env: NodeJS.ProcessEnv): string
}
const ROOT = mkdtempSync(join(tmpdir(), 'p0-kernel-group-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const A = 'src/server/kernel/oracles/app-a.ts'
const B = 'src/server/elsewhere/app-b.ts' // on the kernel lane through the manifest only
const PLAIN = ['scripts/lib/app-c.mts', 'worker/app-d.ts'] as const
const ID_A = 'pmr-00000000000a'
const ID_B = 'pmr-00000000000b'

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const put = (repo: string, file: string, text: string) => {
  mkdirSync(dirname(join(repo, file)), { recursive: true })
  writeFileSync(join(repo, file), text)
}

let seq = 0
function fixture() {
  const dir = join(ROOT, `case-${++seq}`)
  const [repo, stateDir] = [join(dir, 'repo'), join(dir, 'state')]
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  put(repo, 'scripts/kernel-manifest.json', JSON.stringify({ files: [B] }))
  put(repo, 'scripts/kovo-dispatch.mjs', "console.log('[kovo-dispatch] start fake')\n")
  for (const f of [A, B, ...PLAIN]) put(repo, f, 'export {}\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  const sha = git(repo, 'rev-parse', 'HEAD')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_POST_MERGE_P0_AUTODISPATCH: '1',
  }
  const finding = (id: string, file: string, over: Partial<FindingRecord> = {}): FindingRecord => ({
    kind: 'finding',
    id,
    reviewId: 'rv-1',
    severity: 'P0',
    ruleId: 'R6',
    file,
    line: 1,
    edge: null,
    proof: 'synthetic',
    branch: 'agents/app-a-feature',
    blame: 'single',
    landed: [],
    base: sha,
    head: sha,
    status: 'open',
    ts: new Date().toISOString(),
    ...over,
  })
  const dispatchOpen = () => {
    const { findings } = foldLedger(readLedger(ledgerPath(stateDir)).records)
    return dispatchOpenP0s({ repo, stateDir, findings }, { env, say: () => {} })
  }
  return { repo, stateDir, env, finding, dispatchOpen }
}

test('two kernel P0s of one review and one branch on disjoint files: one worker owns both', async () => {
  const f = fixture()
  appendLedger(ledgerPath(f.stateDir), [f.finding(ID_A, A), f.finding(ID_B, B)])
  const outcomes = await f.dispatchOpen()
  assert.deepEqual(
    outcomes.map(o => [o.id, o.status, 'lead' in o ? o.lead : null]),
    [
      [ID_A, 'dispatched', null],
      [ID_B, 'grouped', ID_A],
    ],
  )
  const p0Dir = join(f.stateDir, 'post-merge-p0')
  const brief = readFileSync(join(p0Dir, `${ID_A}.prompt.md`), 'utf8')
  for (const id of [ID_A, ID_B]) assert.ok(brief.includes(`Fixes-post-merge: ${id}`), id)
  const [node] = JSON.parse(readFileSync(join(p0Dir, `${ID_A}.dag.json`), 'utf8'))
  for (const file of [A, B]) assert.ok(node.lease.includes(file), file)
  assert.ok(!existsSync(join(p0Dir, `${ID_B}.dag.json`)), 'no second worker')
})

// 2026-12-28: the lead's combined fix was rejected; its member was then dispatched alone and never saw why.
test('a member dispatched after its lead was rejected gets the rejection, another P0 does not', async () => {
  const f = fixture()
  const ts = new Date().toISOString()
  const leadPid = 1
  appendLedger(ledgerPath(f.stateDir), [
    f.finding(ID_A, A),
    { kind: 'p0_grouped', id: ID_A, lead: ID_B, stream: `fix-p0-${ID_B}`, leadPid, ts },
    f.finding('pmr-00000000000c', PLAIN[0], { reviewId: 'rv-3' }),
  ])
  const rejects = join(f.stateDir, 'review-rejects')
  mkdirSync(rejects)
  writeFileSync(join(rejects, `fix-p0-${ID_B}-w-0123456789ab.md`), 'Counterexample A confirms.\n')
  writeFileSync(join(rejects, `fix-p0-${ID_B}0-0123456789ab.md`), 'Of another finding.\n')
  await f.dispatchOpen()
  const brief = (id: string) =>
    readFileSync(join(f.stateDir, 'post-merge-p0', `${id}.prompt.md`), 'utf8')
  assert.match(brief(ID_A), /rejected by the independent kernel review/)
  assert.match(brief(ID_A), /^ {4}Counterexample A confirms\.$/m)
  assert.doesNotMatch(brief(ID_A), /Of another finding/)
  assert.doesNotMatch(brief('pmr-00000000000c'), /kernel review rejection/)
})

// A kernel review and a diff review of one landing cover different ranges: that late P0 waits for the file instead.
for (const [lateId, over, status] of [
  [ID_B, {}, 'grouped'],
  ['kernel-app.b-p0-0123456789', {}, 'grouped'],
  ['kernel-app-b-p0-0123456789', { base: 'e'.repeat(40) }, 'coalesced'],
] as const)
  test(`a P0 filed on the file of a running fix is told to its worker, once (${status}): ${lateId}`, async t => {
    const f = fixture()
    const stop = join(f.stateDir, 'stop')
    t.after(() => writeFileSync(stop, ''))
    // The worker outlives the passes below, as a real repair does.
    put(
      f.repo,
      'scripts/kovo-dispatch.mjs',
      `import { existsSync } from 'node:fs'
console.log('[kovo-dispatch] start fake')
const timer = setInterval(() => existsSync(${JSON.stringify(stop)}) && clearInterval(timer), 50)
`,
    )
    appendLedger(ledgerPath(f.stateDir), [f.finding(ID_A, A)])
    assert.equal((await f.dispatchOpen())[0]?.status, 'dispatched')
    const late = f.finding(lateId, A, {
      reviewId: 'rv-2',
      proof: 'the same defect, seen again',
      ...over,
    })
    appendLedger(ledgerPath(f.stateDir), [late])
    const pass = async () => (await f.dispatchOpen()).find(o => o.id === lateId)
    const inbox = join(f.stateDir, 'inbox.jsonl')
    const told = () =>
      (existsSync(inbox) ? readFileSync(inbox, 'utf8') : '')
        .split('\n')
        .filter(Boolean)
        .map(parseSteerLine)
        .flatMap(l => (l.kind === 'record' ? [l.record.text] : []))

    assert.equal((await pass())?.status, status)
    assert.deepEqual(told(), [], 'the worker has announced no inbox yet')

    const stream = `fix-p0-${ID_A}`
    const jobLog = join(f.stateDir, 'job.log')
    const facts = { stream, backend: 'claude', node: 'local', host: null, sessionId: null } as const
    const at = { worktreeDir: f.repo, inboxPath: inbox, updatedAt: new Date().toISOString() }
    writeFileSync(
      jobLog,
      `${formatInboxMarker({ ...facts, ...at, pid: process.pid, state: 'running' })}\n`,
    )
    writeDispatchedRecord(
      {
        ...{ stream, backend: 'claude', pid: process.pid, owner: null, sessionId: null },
        ...{ jobLogDir: f.stateDir, worktreeDir: null, state: 'running', jobLog },
        updatedAt: at.updatedAt,
      },
      f.env,
    )
    assert.equal((await pass())?.status, status)
    assert.equal((await pass())?.status, status)
    const [text, ...more] = told()
    assert.deepEqual(more, [], 'told once')
    assert.ok(text?.includes(`\nFixes-post-merge: ${lateId}\n`), text)
    assert.ok(text?.includes('the same defect, seen again'), text)
  })

test('the lead waits behind a queued ticket: its kernel sibling waits too, though its own file is free', async () => {
  const f = fixture()
  git(f.repo, 'checkout', '-q', '-b', 'agents/app-a-writer')
  put(f.repo, A, 'export const held = 1\n')
  git(f.repo, 'commit', '-q', '-am', 'writer')
  const sha = git(f.repo, 'rev-parse', 'HEAD')
  git(f.repo, 'checkout', '-q', 'main')
  enqueueBranch({ branch: 'agents/app-a-writer', sha }, { file: queuePath(f.env) })
  appendLedger(ledgerPath(f.stateDir), [f.finding(ID_A, A), f.finding(ID_B, B)])
  assert.deepEqual(
    (await f.dispatchOpen()).map(o => [o.id, o.status, 'holder' in o ? o.holder : null]),
    [
      [ID_A, 'coalesced', 'agents/app-a-writer'],
      [ID_B, 'coalesced', 'agents/app-a-writer'],
    ],
  )
  const { coalesced } = foldLedger(readLedger(ledgerPath(f.stateDir)).records)
  assert.deepEqual([...coalesced.keys()].sort(), [ID_A, ID_B], 'both are re-evaluated next pass')
})

test('grouping boundary: only kernel P0s of the same review and the same single branch', () => {
  const f = fixture()
  const groups = (a: Partial<FindingRecord>, b: Partial<FindingRecord>, repo = f.repo) =>
    groupP0s([f.finding(ID_A, A, a), f.finding(ID_B, B, b)], new Map(), sameKernelBranchIn(repo))
      .length
  assert.equal(groups({}, {}), 1)
  assert.equal(groups({}, { reviewId: 'rv-2' }), 2, 'another review')
  assert.equal(groups({}, { branch: 'agents/app-b-feature' }), 2, 'another branch')
  assert.equal(groups({ branch: null }, { branch: null }), 2, 'unattributed in a merge batch')
  const both = 'agents/app-a-feature,agents/app-b-feature'
  assert.equal(groups({ branch: both }, { branch: both }), 2, 'blame names several branches')
  assert.equal(groups({}, { file: PLAIN[0] }), 2, 'one file is not kernel')
  assert.equal(groups({ file: PLAIN[0] }, { file: PLAIN[1] }), 2, 'non-kernel P0s stay parallel')
  assert.equal(groups({}, {}, join(f.repo, 'absent')), 2, 'unreadable manifest never groups')
  // One R3-05 review covers exactly one landing: grouped even when its branch ref is gone.
  const r305 = { reviewId: 'kernel-app-a', branch: null }
  assert.equal(groups(r305, { ...r305, file: PLAIN[0] }), 1)
  assert.equal(groups(r305, { ...r305, reviewId: 'kernel-app-b' }), 2)
})
