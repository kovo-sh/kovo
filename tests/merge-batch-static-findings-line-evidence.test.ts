/**
 * merge-batch-static-findings `redGateOwnership` needs LINE evidence (merge-batch-static-findings-blame): a file's
 * sole toucher whose change sits on other lines is never ejected (the group keeps today's split), a member whose own
 * hunk holds the cited line is, exclusivity is decided per finding file, and blame runs once per file, not per
 * finding. Hermetic: real temp git repos, no network.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { GitRunner, OwnedBranch } from '../scripts/lib/merge-batch-blame.mts'
import { redGateOwnership } from '../scripts/lib/merge-batch-static-findings.mts'

const GIT_ENV: Record<string, string | undefined> = {
  ...process.env,
  GIT_AUTHOR_NAME: 'le-test',
  GIT_AUTHOR_EMAIL: 'le@test.local',
  GIT_COMMITTER_NAME: 'le-test',
  GIT_COMMITTER_EMAIL: 'le@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const STEP = 'function growth & file size baseline ratchet'
const gateLog = (body: string) =>
  [
    '',
    `== ${STEP}`,
    body,
    '',
    '== phase summary',
    `worker-gate: FAILED_PHASES=static: ${STEP}`,
    '',
  ].join('\n')
const LINES = Array.from({ length: 12 }, (_, i) => `export const v${i + 1} = ${i + 1}`)
const fileWith = (edits: Record<number, string>) =>
  `${LINES.map((l, i) => (edits[i + 1] ? `${l} // ${edits[i + 1]}` : l)).join('\n')}\n`

/** Base + b1 (solo.ts line 2, the file's sole toucher) + b2 (pair.ts line 3) + b3 (pair.ts line 10). */
function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-le-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({ 'src/solo.ts': fileWith({}), 'src/pair.ts': fileWith({}) }, 'base')
  const group: OwnedBranch[] = []
  const members: Record<string, Record<string, string>> = {
    b1: { 'src/solo.ts': fileWith({ 2: 'b1' }) },
    b2: { 'src/pair.ts': fileWith({ 3: 'b2' }) },
    b3: { 'src/pair.ts': fileWith({ 10: 'b3' }) },
  }
  for (const [name, files] of Object.entries(members)) {
    git('checkout', '-q', '-b', name, 'main')
    group.push({ name, sha: commit(files, name) })
  }
  git('checkout', '-q', '-b', 'tip', 'main')
  git('merge', '-q', '--no-edit', 'b1', 'b2', 'b3')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const calls: string[][] = []
  const runner: GitRunner = (cwd, args) => {
    calls.push(args)
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
  }
  const noReach = { reach: () => ({ kind: 'closure' as const, tests: new Set<string>() }) }
  const own = (body: string) =>
    redGateOwnership(
      runner,
      repo,
      { baseSha: base, tip, group, gateLog: gateLog(body), baseRed: [] },
      noReach,
    )
  return { group, own, calls }
}

test('a sole toucher whose change is on other lines is not ejected; the member whose hunk holds it is', t => {
  const { group, own } = setup(t)
  const off = own('FAIL src/solo.ts:9 [growth] v9 grew')
  assert.equal(
    off.own.kind,
    'ambiguous',
    'b1 only touched solo.ts line 2: no line evidence for line 9',
  )
  assert.equal(
    off.lines[0],
    'STATIC_KEPT batch=3 reason=src/solo.ts:9 touched by b1; line evidence names none',
  )
  const on = own('FAIL src/solo.ts:2 [growth] v2 grew')
  assert.deepEqual(on.own, {
    kind: 'eject',
    owners: [{ member: group[0], tests: ['src/solo.ts'], exclusive: ['src/solo.ts'] }],
    tests: ['src/solo.ts'],
  })
  const mixed = own('FAIL src/solo.ts:2 a\nFAIL src/solo.ts:9 b')
  assert.equal(mixed.own.kind, 'ambiguous', 'one unproven finding keeps the whole split')
})

test('exclusivity is per finding: a file two owners hold findings in is exclusive to neither', t => {
  const { group, own } = setup(t)
  const r = own('FAIL src/pair.ts:3 a\nFAIL src/pair.ts:10 b\nFAIL src/solo.ts:2 c')
  assert.equal(r.own.kind, 'ambiguous', 'every member owns a finding')
  const two = own('FAIL src/pair.ts:3 a\nFAIL src/pair.ts:10 b')
  assert.deepEqual(two.own, {
    kind: 'eject',
    owners: [
      { member: group[1], tests: ['src/pair.ts'], exclusive: [] },
      { member: group[2], tests: ['src/pair.ts'], exclusive: [] },
    ],
    tests: ['src/pair.ts'],
  })
})

test('blame runs once per cited file, not once per finding', t => {
  const { own, calls } = setup(t)
  const body = [2, 4, 6, 9].map(l => `FAIL src/solo.ts:${l} x`).join('\n')
  own(`${body}\nFAIL src/pair.ts:3 y\nFAIL src/pair.ts:5 z`)
  const blames = calls.filter(a => a[0] === 'blame')
  assert.deepEqual(
    blames.map(a => a.at(-1)),
    ['src/solo.ts', 'src/pair.ts'],
  )
  assert.ok(blames.every(a => a.includes('--incremental') && !a.includes('-L')))
})
