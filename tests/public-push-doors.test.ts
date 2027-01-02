/**
 * Both doors of the push guard: the entry of the merge train (`merge-train-queue.mjs enqueue`) and every caller that
 * pushes to origin (landing, catch-up, CI healer, `merge-stream.sh --push`). Real functions and processes over a real
 * bare origin, with made-up sources. No output and no ledger may hold a matched value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { HealJob, HealTick } from '../scripts/lib/ci-heal-job.mts'
import { runHealJob } from '../scripts/lib/ci-heal-job.mts'
import { createLandingPublisher, defaultRunHook } from '../scripts/lib/merge-batch-publish.mts'
import { readLandingPushIncident } from '../scripts/lib/merge-batch-push-incident.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import {
  type Files,
  KEY,
  NAME,
  PARAGRAPH,
  assertNothingPrivate,
  pushRig,
} from './helpers/private-push-rig.ts'

const SCRIPTS = resolve(import.meta.dirname, '..', 'scripts')
const BRANCH = 'agents/work'
const MANIFEST = { 'scripts/kernel-manifest.json': '{"version":1,"files":[]}\n' }

/** A way to make the sources unusable, and the reason the doors give. */
const FAULTS: readonly (readonly [RegExp, Files])[] = [
  [/it cannot be read \(ENOENT\)/, { 'sources.json': null }],
  [/it is not valid JSON/, { 'sources.json': `{"${KEY}` }],
  [/hold no key/, { 'keys/a.key': '', 'keys/b.key': '' }],
  [/"names" holds no name/, { 'names.txt': '' }],
  [/holds no report text/, { 'reports/case/one.md': '' }],
]

/** Everything written below `dir`, as one text. */
const written = (dir: string): string =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => readFileSync(join(e.parentPath, e.name), 'utf8'))
    .join('\n')

/** The rig with a state directory, this host as its train host, and an environment no real state leaks into. */
function doorRig(t: TestContext) {
  const r = pushRig(t, MANIFEST)
  const state = join(r.root, 'state')
  mkdirSync(state)
  seedThisHostTrainRecord(state)
  const env = {
    ...Object.fromEntries(Object.entries(r.gitEnv).filter(([k]) => !/^_?KOVO_|^NODE_TEST/.test(k))),
    ...r.env,
    ...{ HOME: r.root, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    ...{ KOVO_TMPDIR: join(r.root, 'tmp'), KOVO_POOL_OFF: '1', KOVO_NO_REMOTE_SYNC: '1' },
    KOVO_MERGE_LOCK_DIR: join(state, 'merge.lock'),
  }
  // The in-process callers read `process.env`.
  const saved = { ...process.env }
  Object.assign(process.env, r.env, { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state })
  t.after(() => void (process.env = saved))
  /** A branch whose first commit holds `files` and whose second deletes them again. */
  const addedAndDeleted = (files: Files) => {
    r.git('checkout', '-q', '-B', BRANCH, 'main')
    const first = r.commit({ ...files, 'kept.txt': 'kept\n' })
    const head = r.commit(Object.fromEntries(Object.keys(files).map(f => [f, null])))
    r.git('checkout', '-q', 'main')
    return { first, head }
  }
  const run = (cmd: string, args: string[], over: Record<string, string> = {}) => {
    const p = spawnSync(cmd, args, { cwd: r.repo, encoding: 'utf8', env: { ...env, ...over } })
    return { status: p.status, out: p.stdout + p.stderr }
  }
  return { ...r, state, run, addedAndDeleted }
}

test('enqueue refuses a branch before any check, and no flag turns that off', t => {
  const r = doorRig(t)
  const enqueue = (over: Record<string, string>, ...flags: string[]) =>
    r.run(
      process.execPath,
      [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH, ...flags],
      over,
    )
  const pushes = { KOVO_PUSH_HOST: '1' }
  const { first } = r.addedAndDeleted({
    'src/a.ts': `// ${PARAGRAPH.join('\n// ')}\nconst k = '${KEY}'\n`,
    [`${NAME}.md`]: 'x\n',
  })
  for (const flags of [[], ['--skip-check'], ['--preflight-verified', '--skip-preflight-review']]) {
    const p = enqueue(pushes, ...flags)
    assert.equal(p.status, 1, p.out)
    assert.match(p.out, /ENQUEUE_REFUSED_PRIVATE_CONTENT/)
    const at = `commit ${first.slice(0, 12)}`
    assert.ok(p.out.includes(`${at} (name withheld): name (private app name)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:1: report (report text)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:3: key (model key file 1)`), p.out)
    assert.match(p.out, /Rewrite the history .* a later commit that deletes it is not enough/)
    assert.match(p.out, /Replace a real key by a new one first; it counts as leaked only once/)
    assert.doesNotMatch(p.out, /PRE_ENQUEUE/, 'no check was placed')
    assertNothingPrivate(p.out)
  }
  const queued = () => {
    const file = join(r.state, 'merge-train-queue.json')
    return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).entries.length : 0
  }
  assert.equal(queued(), 0)
  assertNothingPrivate(written(r.state))

  const wrong = enqueue({ KOVO_PUSH_HOST: 'yes' }, '--skip-check')
  assert.deepEqual([wrong.status, queued()], [75, 0], wrong.out)
  // Not the host that pushes: the sources are not even looked for, and the entry says so in one line.
  const elsewhere = enqueue({ KOVO_PRIVATE_SOURCES: '/nowhere' }, '--skip-check')
  assert.deepEqual([elsewhere.status, queued()], [0, 1], elsewhere.out)
  assert.equal(elsewhere.out.match(/only the public checks ran/g)?.length, 1)
})

test('enqueue on the host that pushes refuses without usable sources, and takes a clean branch', t => {
  for (const [reason, change] of FAULTS) {
    const r = doorRig(t)
    r.addedAndDeleted({ 'src/a.ts': 'a\n' })
    const argv = [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH]
    const enqueue = () =>
      r.run(process.execPath, [...argv, '--skip-check'], { KOVO_PUSH_HOST: '1' })
    if (reason === FAULTS[0]![0]) {
      const clean = enqueue()
      assert.equal(clean.status, 0, clean.out)
      assert.match(clean.out, /PUBLIC_PUSH_GUARD .* clean \(\d+ key values of 2 files, 2 names, /)
      r.git('branch', '-f', BRANCH, r.git('commit-tree', `${BRANCH}^{tree}`, '-p', BRANCH, '-m', 'n'))
    }
    r.secret(change)
    const p = enqueue()
    assert.equal(p.status, 75, p.out)
    assert.match(p.out, reason)
    assertNothingPrivate(p.out)
  }
})

/** The train's publisher on the rig's repository; `land` fast-forwards the local main as merge-batch does. */
function publisher(r: ReturnType<typeof doorRig>) {
  const said: string[] = []
  const say = (l: string) => void said.push(l)
  const at = { repo: r.repo, base: 'main', stateDir: r.state, push: true, timeoutMs: 60_000 }
  const pub = createLandingPublisher({
    ...{ ...at, now: Date.now, say, warn: say, startSync: () => {}, onLanded: () => {} },
    run: defaultRunHook,
    revParse: ref => r.git('rev-parse', ref),
    isAncestor: (a, b) =>
      spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: r.repo }).status === 0,
  })
  const land = (sha: string, branches: string[]) =>
    pub.land({ group: 1, sha, branches, passedAt: Date.now() }, stage => {
      if (stage !== 'prepare') r.git('merge', '-q', '--ff-only', sha)
      return { ok: true } as never
    })
  const finish = () =>
    pub.finish(r.git('rev-parse', 'main'), { repo: r.repo, base: 'main' }, { warn: say })
  return { land, finish, said }
}

test('a landing with private content is refused like push protection, under its own reason', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const { head, first } = r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const p = publisher(r)
  const refused = p.land(head, [BRANCH, 'agents/other'])
  assert.equal(refused.kind, 'content_refused')
  const incident = readLandingPushIncident(r.state)
  assert.equal(incident?.reason, 'private_content')
  assert.ok(incident.detail.includes(`commit ${first.slice(0, 12)} src/a.ts:1: key`), incident.detail)
  assert.equal(r.originHead(), before)
  assertNothingPrivate([JSON.stringify(refused), ...p.said, written(r.state)].join('\n'))

  // The split of the refused group still lands the member that is clean.
  r.git('checkout', '-q', '-b', 'agents/other', 'main')
  const clean = r.commit({ 'b.txt': 'b\n' })
  r.git('checkout', '-q', 'main')
  assert.equal(p.land(clean, ['agents/other']).kind, 'landed', p.said.join('\n'))
  assert.equal(r.originHead(), clean)
  assert.equal(readLandingPushIncident(r.state), null)
})

test('a landing is not pushed unchecked: every source fault is an incident, never transport', t => {
  for (const [reason, change] of FAULTS) {
    const r = doorRig(t)
    const before = r.originHead()
    const { head } = r.addedAndDeleted({ 'src/a.ts': 'a\n' })
    r.secret(change)
    const p = publisher(r)
    const out = p.land(head, [BRANCH])
    assert.ok(out.kind === 'not_published' && out.outcome.kind === 'infra_fault', out.kind)
    assert.equal(readLandingPushIncident(r.state)?.reason, 'push_guard_fault')
    assert.match(out.outcome.detail, reason)
    assert.equal(r.originHead(), before)
    assertNothingPrivate(out.outcome.detail + p.said.join('\n'))
  }
})

test('the catch-up push at the end of a run goes through the same check', t => {
  const r = doorRig(t)
  const before = r.originHead()
  r.commit({ 'src/a.ts': `${KEY}\n` })
  const p = publisher(r)
  assert.equal(p.finish().push, 'failed')
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  assert.equal(r.originHead(), before)
  assertNothingPrivate(p.said.join('\n') + written(r.state))

  r.git('reset', '-q', '--hard', 'origin/main')
  const clean = r.commit({ 'src/b.ts': 'b\n' })
  assert.equal(publisher(r).finish().push, 'ok')
  assert.equal(r.originHead(), clean)
})

test('the CI healer pushes through the same check', t => {
  const heal = (r: ReturnType<typeof doorRig>) => {
    const real = (cmd: string, args: string[], o: { cwd?: string } = {}) => {
      if (cmd !== 'git') return { code: 0, stdout: '{"status":"MERGED"}', stderr: '' }
      const p = spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: r.gitEnv })
      return { code: p.status ?? 1, stdout: p.stdout, stderr: p.stderr }
    }
    const notes: string[] = []
    const note = (...a: unknown[]) => void notes.push(JSON.stringify(a))
    const tick = {
      ...{ opts: { branch: 'main', maxAttempts: 1 }, exec: real, remote: real, env: process.env },
      ...{ paths: { lockFile: join(r.state, 'main-red.lock') }, root: r.repo, dry: false },
      ...{ event: note, stderr: note, base: {}, runId: '1', dossier: { headSha: r.originHead() } },
      escalate: (reason: string) => (note(reason), { code: 2, result: { status: reason } }),
    } as unknown as HealTick
    const job = {
      ...{ stream: 'work', promptFile: join(r.state, 'x.prompt.md'), priority: 'high', attempt: 1 },
      ...{ finish: (...a: unknown[]) => (note(...a), null), defer: note, stopRedMain: note },
    } as unknown as HealJob
    writeFileSync(job.promptFile, 'heal\n')
    const status = runHealJob(tick, job, 'lock-1')?.result.status
    return { status, notes: notes.join('\n') }
  }
  const r = doorRig(t)
  const before = r.originHead()
  r.git('branch', BRANCH)
  r.commit({ 'src/a.ts': `${KEY}\n` })
  const refused = heal(r)
  assert.equal(refused.status, 'private_content_after_local_merge', refused.notes)
  assert.equal(r.originHead(), before)
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  assertNothingPrivate(refused.notes + written(r.state))

  r.git('reset', '-q', '--hard', 'origin/main')
  const clean = r.commit({ 'src/b.ts': 'b\n' })
  r.secret({ 'sources.json': null })
  assert.equal(heal(r).status, 'push_guard_fault_after_local_merge')
  r.secret({ 'sources.json': JSON.stringify(r.sources) })
  const healed = heal(r)
  assert.equal(healed.status, 'HEALED', healed.notes)
  assert.equal(r.originHead(), clean)
})

test('merge-stream.sh --push pushes through the same check', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const gate = ['--base', 'main', '--push', '--skip-kernel-review', '--gate-cmd', 'true']
  const land = () => r.run('bash', [join(SCRIPTS, 'merge-stream.sh'), BRANCH, ...gate])
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const main = r.git('rev-parse', 'main')
  const refused = land()
  assert.match(refused.out, /push=failed/)
  assert.match(refused.out, /refused before the push, private content .* never push it by hand/)
  assert.equal(r.originHead(), before)
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
  const log = /log=(\S+?)\)/.exec(refused.out)![1]!
  assert.match(readFileSync(log, 'utf8'), /LANDING_PUSH_BLOCKED reason=private_content/)
  assertNothingPrivate(refused.out + written(r.state))

  r.git('reset', '-q', '--hard', main)
  r.addedAndDeleted({ 'src/b.ts': 'b\n' })
  const pushed = land()
  assert.match(pushed.out, /push=ok/)
  assert.equal(r.originHead(), r.git('rev-parse', 'main'))
  assert.notEqual(r.originHead(), before)
})
