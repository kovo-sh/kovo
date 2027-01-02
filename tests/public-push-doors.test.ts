/**
 * The doors of the push guard (scripts/lib/public-push-guard.mts; what it finds: public-push-guard.test.ts): every way
 * into the merge train's queue, and every caller that pushes to origin (landing, catch-up, CI healer, `merge-stream.sh
 * --push`). Real git repositories, processes and bare origins, with made-up keys, names and reports. No output and no
 * ledger may hold a matched value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import type { HealJob, HealTick } from '../scripts/lib/ci-heal-job.mts'
import { runHealJob } from '../scripts/lib/ci-heal-job.mts'
import { readLandingPushIncident } from '../scripts/lib/merge-batch-push-incident.mts'
import { DEFAULT_LANDING } from '../scripts/lib/merge-batch-ticket-landing.mts'
import { createDagMergeTrain } from '../scripts/lib/merge-train-dag-train.mts'
import { BRANCH, doorRig, publisher, queuedIn, written } from './helpers/private-push-doors.ts'
import {
  type Files,
  KEY,
  NAME,
  PARAGRAPH,
  SECOND_KEY,
  COMMON,
  assertNothingPrivate,
} from './helpers/private-push-rig.ts'

const SCRIPTS = resolve(import.meta.dirname, '..', 'scripts')

/** A way to make the sources unusable, and the reason the doors give. */
const FAULTS: readonly (readonly [RegExp, Files])[] = [
  [/it cannot be read \(ENOENT\)/, { 'sources.json': null }],
  [/it is not valid JSON/, { 'sources.json': `{"${KEY}` }],
  [/model key file 2 holds no key/, { 'keys/b.key': '' }],
  [/"names" holds no name/, { 'names.txt': '' }],
  [/holds no report text/, { 'reports/case/one.md': '' }],
]

test('enqueue refuses a branch before any check, and no flag turns that off', t => {
  const r = doorRig(t)
  const enqueue = (over: Record<string, string>, ...flags: string[]) =>
    r.run(
      process.execPath,
      [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH, ...flags],
      over,
    )
  const { first } = r.addedAndDeleted({
    'src/a.ts': `// ${PARAGRAPH.join('\n// ')}\nconst k = '${KEY}'\n`,
    [`${NAME}.md`]: 'x\n',
  })
  for (const flags of [[], ['--skip-check'], ['--preflight-verified', '--skip-preflight-review']]) {
    const p = enqueue({}, ...flags)
    assert.equal(p.status, 1, p.out)
    assert.match(p.out, /ENQUEUE_REFUSED_PRIVATE_CONTENT/)
    const at = `commit ${first.slice(0, 12)}`
    assert.ok(p.out.includes(`${at} (name withheld): name (private app name)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:1: report (report text)`), p.out)
    assert.ok(p.out.includes(`${at} src/a.ts:3: key (model key file 1, line 1)`), p.out)
    assert.match(p.out, /Rewrite the history .* a later commit that deletes it is not enough/)
    assert.match(p.out, /Replace a real key by a new one first; it counts as leaked only once/)
    assert.doesNotMatch(p.out, /PRE_ENQUEUE/, 'no check was placed')
    assertNothingPrivate(p.out)
  }
  const queued = () => queuedIn(r.state)
  assert.equal(queued(), 0)
  assertNothingPrivate(written(r.state))

  // No sources file at its place: this host does not check, and the entry says so in one line.
  const elsewhere = enqueue({ KOVO_PRIVATE_SOURCES: '/nowhere' }, '--skip-check')
  assert.deepEqual([elsewhere.status, queued()], [0, 1], elsewhere.out)
  assert.equal(elsewhere.out.match(/only the public checks ran/g)?.length, 1)
})

test('enqueue refuses on a host whose sources file is there and broken, and takes a clean branch', t => {
  for (const [reason, change] of FAULTS.slice(1)) {
    const r = doorRig(t)
    r.addedAndDeleted({ 'src/a.ts': 'a\n' })
    const argv = [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH]
    const enqueue = () => r.run(process.execPath, [...argv, '--skip-check'])
    if (reason === FAULTS[1]![0]) {
      const clean = enqueue()
      assert.equal(clean.status, 0, clean.out)
      assert.match(clean.out, /PUBLIC_PUSH_GUARD .* clean \(\d+ key values of 2 files, 2 names, /)
      r.git(
        'branch',
        '-f',
        BRANCH,
        r.git('commit-tree', `${BRANCH}^{tree}`, '-p', BRANCH, '-m', 'n'),
      )
    }
    r.secret(change)
    const p = enqueue()
    assert.equal(p.status, 75, p.out)
    assert.match(p.out, reason)
    assertNothingPrivate(p.out)
  }
})

test('what enqueue compares with is what origin has, not local main', t => {
  const r = doorRig(t)
  const argv = [join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH]
  r.commit({ 'old.ts': `${KEY}\n` })
  r.addedAndDeleted({ 'a.txt': 'a\n' })
  const p = r.run(process.execPath, [...argv, '--skip-check'])
  assert.equal(p.status, 75, p.out)
  assert.match(p.out, /UNCHECKED .* local main itself holds private content that origin does not/)
  assert.equal(queuedIn(r.state), 0)
  assertNothingPrivate(p.out)
})

test('a branch the dispatcher queues in its own process is checked too; a check that cannot run is no verdict', async t => {
  const r = doorRig(t)
  const said: string[] = []
  const train = createDagMergeTrain({
    ...{ repo: r.repo, env: process.env, lockTimeoutMs: 30, lockPollMs: 10 },
    say: l => void said.push(l),
  })
  const enqueue = () => {
    const landing = DEFAULT_LANDING
    return train.enqueue(BRANCH, { stream: 'work', preflightVerified: true, drum: null, landing })
  }
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const refused = await enqueue()
  assert.equal(refused.status, 'DROPPED', refused.line)
  assert.match(refused.line, /ENQUEUE_REFUSED_PRIVATE_CONTENT .*src\/a\.ts:1: key/s)
  assert.equal(queuedIn(r.state), 0)

  r.addedAndDeleted({ 'src/b.ts': 'b\n' })
  r.secret({ 'keys/b.key': '' })
  const ledger = written(r.state)
  const unchecked = await enqueue()
  assert.equal(unchecked.status, 'LOCK_TIMEOUT', unchecked.line)
  assert.match(said.join('\n'), /MERGE_ENQUEUE_UNCHECKED .*model key file 2 holds no key/)
  assert.deepEqual([queuedIn(r.state), written(r.state)], [0, ledger], 'nothing is held against it')
  assertNothingPrivate(said.join('\n') + written(r.state))
})

test('a landing with private content is refused like push protection, under its own reason', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const { head, first } = r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const p = publisher(r)
  const refused = p.land(head, [BRANCH, 'agents/other'])
  assert.equal(refused.kind, 'content_refused')
  const incident = readLandingPushIncident(r.state)
  assert.equal(incident?.reason, 'private_content')
  assert.ok(
    incident.detail.includes(`commit ${first.slice(0, 12)} src/a.ts:1: key`),
    incident.detail,
  )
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

test('a clean branch is not blamed for content that local main holds and origin does not', t => {
  const r = doorRig(t)
  const before = r.originHead()
  r.commit({ 'old.ts': `${KEY}\n` })
  const { head } = r.addedAndDeleted({ 'clean.ts': 'export {}\n' })
  const out = publisher(r).land(head, ['agents/clean'])
  assert.ok(out.kind === 'not_published' && out.outcome.kind === 'infra_fault', out.kind)
  assert.match(out.outcome.detail, /local main itself holds private content/)
  assert.equal(r.originHead(), before)
  // A landing with a key of its own is told of that one only.
  const own = r.addedAndDeleted({ 'own.ts': `${KEY}\n` })
  const refused = publisher(r).land(own.head, [BRANCH])
  assert.ok(refused.kind === 'content_refused', refused.kind)
  assert.match(refused.note, /own\.ts:1/)
  assert.doesNotMatch(refused.note, /old\.ts/)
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

test('the CI healer lands through the same check before main moves, and pushes through it', t => {
  const r = doorRig(t)
  const gate = ['--skip-kernel-review', '--gate-cmd', 'true']
  const heal = () => {
    const real = (cmd: string, args: string[], o: { cwd?: string } = {}) => {
      if (cmd === 'node') return { code: 0, stdout: '', stderr: '' } // the heal worker: its branch is there
      const [script, ...rest] = args
      const argv = cmd === 'bash' ? [join(SCRIPTS, '..', script!), ...rest, ...gate] : args
      const p = spawnSync(cmd, argv, { cwd: o.cwd, encoding: 'utf8', env: r.env })
      return { code: p.status ?? 1, stdout: p.stdout, stderr: p.stderr }
    }
    const notes: string[] = []
    const note = (...a: unknown[]) => void notes.push(JSON.stringify(a))
    const end = (status: string) => (note(status), { code: 2, result: { status } })
    const tick = {
      ...{ opts: { branch: 'main', maxAttempts: 1 }, exec: real, remote: real, env: r.env },
      ...{ paths: { lockFile: join(r.state, 'main-red.lock') }, root: r.repo, dry: false },
      ...{ event: note, stderr: note, base: {}, runId: '1', dossier: { headSha: r.originHead() } },
      escalate: end,
    } as unknown as HealTick
    const job = {
      ...{ stream: 'work', promptFile: join(r.state, 'x.prompt.md'), priority: 'high', attempt: 1 },
      ...{ finish: (...a: unknown[]) => (note(...a), null), stopRedMain: note },
      defer: (stage: string) => end(`deferred ${stage}`),
    } as unknown as HealJob
    writeFileSync(job.promptFile, 'heal\n')
    const status = runHealJob(tick, job, `rl-${'0'.repeat(24)}`)?.result.status
    return { status, notes: notes.join('\n') }
  }
  const before = r.originHead()
  const heads = () => [r.git('rev-parse', 'main'), r.originHead()]
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  const refused = heal()
  assert.equal(refused.status, 'private_content', refused.notes)
  assert.deepEqual(heads(), [before, before], 'neither main moved')
  assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')

  r.addedAndDeleted({ 'src/b.ts': 'b\n' })
  r.secret({ 'sources.json': null })
  const unchecked = heal()
  assert.equal(unchecked.status, 'deferred private_check', unchecked.notes)
  assert.deepEqual(heads(), [before, before])
  assertNothingPrivate(refused.notes + unchecked.notes + written(r.state))

  r.secret({ 'sources.json': JSON.stringify(r.sources) })
  const healed = heal()
  assert.equal(healed.status, 'HEALED', healed.notes)
  const [main, origin] = heads()
  assert.ok(main === origin && main !== before)
  assert.equal(readLandingPushIncident(r.state), null)
})

test('merge-stream.sh --push refuses before local main moves; the next push that goes through ends the incident', t => {
  const r = doorRig(t)
  const before = r.originHead()
  const gate = ['--base', 'main', '--push', '--skip-kernel-review', '--gate-cmd', 'true']
  const land = (...how: string[]) =>
    r.run('bash', [join(SCRIPTS, 'merge-stream.sh'), ...how, ...gate])
  const heads = () => [r.git('rev-parse', 'main'), r.originHead()]
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  for (const how of [[BRANCH], ['--train', BRANCH]]) {
    const refused = land(...how)
    assert.equal(refused.status, 1, refused.out)
    assert.match(
      refused.out,
      /private content in the commits to push .* 'main' untouched, nothing pushed/,
    )
    assert.deepEqual(heads(), [before, before])
    assert.equal(readLandingPushIncident(r.state)?.reason, 'private_content')
    const log = /log=(\S+?)\)/.exec(refused.out)![1]!
    assert.match(readFileSync(log, 'utf8'), /LANDING_PUSH_BLOCKED reason=private_content/)
    assertNothingPrivate(refused.out + written(r.state))
  }

  // Nobody has to clean local main up: the next branch lands on it as it is.
  r.addedAndDeleted({ 'src/b.ts': 'b\n' })
  r.secret({ 'keys/b.key': '' })
  for (const how of [[BRANCH], ['--train', BRANCH]]) {
    const unchecked = land(...how)
    assert.equal(unchecked.status, 75, unchecked.out)
    assert.match(unchecked.out, /private content not checked, no verdict on the branch/)
    assert.deepEqual(heads(), [before, before])
  }
  r.secret({ 'keys/b.key': `${KEY}\n` })
  const pushed = land(BRANCH)
  assert.match(pushed.out, /push=ok/)
  const [main, origin] = heads()
  assert.ok(main === origin && main !== before)
  assert.equal(readLandingPushIncident(r.state), null)
})

test('a heal the train could not check for private content is deferred, not a spent attempt', t => {
  const r = doorRig(t)
  r.addedAndDeleted({ 'fix.ts': 'export {}\n' })
  const finished: string[] = []
  const heal = () => {
    const exec = (cmd: string, args: string[]) => {
      if (args[0] === 'scripts/kovo-dispatch.mjs') return { code: 0, stdout: '', stderr: '' } // the heal worker
      const ours = args[0]?.startsWith('scripts/')
      const argv = ours ? [join(SCRIPTS, '..', args[0]!), ...args.slice(1), '--skip-check'] : args
      const p = r.run(cmd, argv)
      return { ...p, code: p.status ?? 1 }
    }
    const note = () => {}
    const tick = {
      ...{ opts: { branch: 'main', maxAttempts: 1 }, exec, remote: exec, env: r.env },
      ...{ paths: { lockFile: join(r.state, 'main-red.lock') }, root: r.repo, dry: false },
      ...{ event: note, stderr: note, base: {}, runId: '1', dossier: { headSha: r.originHead() } },
    } as unknown as HealTick
    const job = {
      ...{ stream: 'work', promptFile: join(r.state, 'x.prompt.md'), priority: 'normal' },
      ...{ attempt: 1, finish: (outcome: string) => (finished.push(outcome), null) },
      defer: (stage: string) => ({ code: 0, result: { status: `deferred ${stage}` } }),
    } as unknown as HealJob
    writeFileSync(job.promptFile, 'heal\n')
    return runHealJob(tick, job, 'none')?.result.status // no red lock: the usual case
  }
  r.secret({ 'sources.json': '{' }) // somebody is in the middle of an edit
  assert.equal(heal(), 'deferred private_check')
  assert.deepEqual([finished, queuedIn(r.state)], [[], 0])
  r.secret({ 'sources.json': JSON.stringify(r.sources) })
  assert.equal(heal(), 'HEAL_ENQUEUED')
  assert.deepEqual([finished, queuedIn(r.state)], [['enqueued'], 1])
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  assert.equal(heal(), undefined)
  assert.deepEqual(finished, ['enqueued', 'enqueue_failed'], 'a refusal is a verdict')
})

test('what main and the release branches of origin have is not new, for a new branch as for main', t => {
  const r = doorRig(t, { 'docs/old.md': `The ${NAME} import and the ${COMMON}.\n` })
  const push = (branch: string) =>
    r.run(process.execPath, [
      ...[join(SCRIPTS, 'lib/public-push-cli.mts'), '--repo', r.repo, '--branch', branch],
    ])
  const main = r.originHead()!
  r.git('branch', 'release/v1.0', main)
  assert.equal(push('release/v1.0').status, 0)
  // Its own commits are read, and what main says already is no find in them.
  r.git('checkout', '-q', '-b', 'release/v1.1', main)
  r.commit({ 'notes.md': `Fixes the ${COMMON}.\n` })
  const plain = push('release/v1.1')
  assert.equal(plain.status, 0, plain.out)
  r.commit({ 'own.ts': `${KEY}\n` })
  for (const branch of ['release/v1.1', 'release/v1.2']) {
    if (branch !== 'release/v1.1') r.git('checkout', '-q', '-b', branch)
    const refused = push(branch)
    assert.equal(refused.status, 3, refused.out)
    assert.match(refused.out, /own\.ts:1: key/)
    assert.doesNotMatch(refused.out, /old\.md|notes\.md/)
    assertNothingPrivate(refused.out)
  }
  // A clone that knows no branch of origin takes nothing for public.
  for (const ref of r.git('for-each-ref', '--format=%(refname)', 'refs/remotes/').split('\n'))
    r.git('update-ref', '-d', ref)
  const unknown = push('release/v1.0')
  assert.equal(unknown.status, 3, unknown.out)
  assert.match(unknown.out, /docs\/old\.md:1: name/)
})

test('a train leaves out and names the branch with private content, before any gate, and lands the others', t => {
  const r = doorRig(t)
  const clean = ['agents/first', 'agents/third'].map(branch => {
    r.git('checkout', '-q', '-b', branch, 'main')
    return r.commit({ [`${branch.slice(7)}.ts`]: 'export {}\n' })
  })
  r.addedAndDeleted({ 'own.ts': `${KEY}\n` })
  const gates = join(r.root, 'gates')
  const train = (...how: string[]) =>
    r.run('bash', [
      ...[join(SCRIPTS, 'merge-stream.sh'), '--train', 'agents/first', BRANCH, 'agents/third'],
      ...['--base', 'main', '--push', '--json', '--skip-kernel-review', ...how],
      ...['--gate-cmd', `echo gate >>'${gates}'`],
    ])
  const before = r.originHead()
  r.secret({ 'keys/b.key': '' })
  const unchecked = train()
  assert.equal(unchecked.status, 75, unchecked.out)
  const none = JSON.parse(unchecked.stdout.trim().split('\n').at(-1)!)
  assert.deepEqual([none.status, none.failed, none.merged], ['TRAIN_ABORTED', [], []])
  assert.equal(r.originHead(), before)

  r.secret({ 'keys/b.key': `${KEY}\n` })
  const p = train()
  const result = JSON.parse(p.stdout.trim().split('\n').at(-1)!)
  assert.deepEqual(
    [result.status, result.merged, result.failed],
    ['TRAIN_PARTIAL', ['agents/first', 'agents/third'], [BRANCH]],
    p.out,
  )
  for (const sha of clean) r.git('merge-base', '--is-ancestor', sha, r.originHead()!)
  assert.equal(r.git('rev-parse', 'main'), r.originHead())
  assert.equal(readFileSync(gates, 'utf8'), 'gate\n'.repeat(result.gateRuns))
  assert.equal(result.gateRuns, 2, 'none for a tip that holds the refused branch')
  assert.equal(readLandingPushIncident(r.state), null)
  assertNothingPrivate(p.out + written(r.state))
})

test('merge-stream.sh --push names private content when the state directory is new', t => {
  const r = doorRig(t)
  r.addedAndDeleted({ 'own.ts': `${KEY}\n` })
  const dir = join(r.root, 'new-state')
  const argv = [BRANCH, '--base', 'main', '--push', '--skip-kernel-review', '--gate-cmd', 'true']
  const p = r.run('bash', [join(SCRIPTS, 'merge-stream.sh'), ...argv], {
    ...{ KOVO_GATE_STATE_DIR: dir, KOVO_STATE_DIR: dir, KOVO_MERGE_LOCK_DIR: join(dir, 'l') },
  })
  assert.match(p.out, /private content/)
  assert.doesNotMatch(p.out, /not checked/)
})

/** `merge-train-queue.mjs enqueue` of the rig's branch. */
const enqueueBranch = (r: ReturnType<typeof doorRig>) =>
  r.run(process.execPath, [
    ...[join(SCRIPTS, 'lib/merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH, '--skip-check'],
  ])

test('a branch refused for the name of a model is let in by what the refusal says to list', t => {
  const r = doorRig(t)
  const model = 'maker-large/maker-small-v4.5-20251001'
  r.secret({ 'keys/b.key': `API_KEY=${KEY}\nMODEL=${model}\n` })
  r.addedAndDeleted({ 'src/a.ts': `export const MODEL = '${model}'\n` })
  const refused = enqueueBranch(r)
  assert.equal(refused.status, 1, refused.out)
  assert.match(refused.out, /src\/a\.ts:1: key \(model key file 2, line 2\)/)
  assert.match(refused.out, /"keys" entry of the file: "notSecret": \{"<credential file>": \["<te/)
  assert.ok(!refused.out.includes(model))

  const notSecret = { 'keys/b.key': [model] }
  const keys = [{ ...r.sources.keys[0], notSecret }]
  r.secret({ 'sources.json': JSON.stringify({ ...r.sources, keys }) })
  const clean = enqueueBranch(r)
  assert.equal(clean.status, 0, clean.out)
  r.addedAndDeleted({ 'src/a.ts': `${KEY}\n` })
  assert.equal(enqueueBranch(r).status, 1)
})

test('a refusal of one key never prints another key of the same file', t => {
  for (const credential of [
    `${SECOND_KEY}= ${KEY}=\n`,
    `${SECOND_KEY}=,${KEY}=\n`,
    JSON.stringify({ s: { [SECOND_KEY]: { refresh: KEY } } }),
  ]) {
    const r = doorRig(t)
    r.secret({ 'keys/a.key': credential })
    const { head } = r.addedAndDeleted({ 'docs/x.md': `${KEY}=\n` })
    const argv = [join(SCRIPTS, 'lib/public-push-cli.mts'), '--repo', r.repo, '--branch', 'main']
    const p = r.run(process.execPath, [...argv, '--check', head])
    assert.equal(p.status, 3, p.out)
    assert.match(p.out, /docs\/x\.md:1: key \(model key file 1, line 1\)/)
    assertNothingPrivate(p.out + written(r.state))
  }
})

test('what a release branch has on origin is public text, for a fix on that branch', t => {
  const r = doorRig(t)
  r.git('checkout', '-q', '-b', 'release/v1.0')
  const text = PARAGRAPH.join(' ')
  r.commit({ 'docs/guide.md': `Hang the ${COMMON} by the dor.\n${text}\n` })
  const push = () =>
    r.run(process.execPath, [
      ...[join(SCRIPTS, 'lib/public-push-cli.mts'), '--repo', r.repo, '--branch', 'release/v1.0'],
    ])
  const first = push()
  assert.equal(first.status, 3, first.out)
  r.git('push', '-q', 'origin', 'release/v1.0')
  r.commit({ 'docs/guide.md': `Hang the ${COMMON} by the door.\n${text} Now.\n` })
  const fixed = push()
  assert.equal(fixed.status, 0, fixed.out)
})

test('only main and the release branches say what is public: no other tracking ref hides a leak or stops a branch', t => {
  const r = doorRig(t)
  r.addedAndDeleted({ 'src/a.ts': `// ${NAME}\n` })
  // Pushed once and taken down on the web page: this clone never hears of it.
  r.git('push', '-q', 'origin', BRANCH)
  r.git('--git-dir', r.origin, 'update-ref', '-d', `refs/heads/${BRANCH}`)
  r.git('fetch', '-q', 'origin', 'main')
  const leak = enqueueBranch(r)
  assert.equal(leak.status, 1, leak.out)
  assert.match(leak.out, /src\/a\.ts:1: name/)

  r.addedAndDeleted({ 'a.ts': 'export {}\n' })
  const main = r.git('rev-parse', 'main')
  const lost = r.git('commit-tree', 'main^{tree}', '-m', 'lost')
  rmSync(join(r.repo, '.git/objects', lost.slice(0, 2), lost.slice(2)))
  const refs = join(r.repo, '.git/refs/remotes/origin')
  mkdirSync(join(refs, 'release'), { recursive: true })
  for (const broken of [lost, 'no commit'])
    for (const ref of ['main', 'release/v1.0']) {
      writeFileSync(join(refs, ref), `${broken}\n`)
      const p = enqueueBranch(r)
      assert.equal(p.status, 75, `${ref}: ${p.out}`)
      assert.match(p.out, /ENQUEUE_REFUSED_PRIVATE_UNCHECKED/)
      assert.equal(queuedIn(r.state), 0)
      if (ref === 'main') writeFileSync(join(refs, ref), `${main}\n`)
      else rmSync(join(refs, ref))
    }
  for (const broken of [lost, 'no commit']) {
    writeFileSync(join(refs, 'old'), `${broken}\n`)
    const p = enqueueBranch(r)
    assert.equal(p.status, 0, p.out)
  }
})
