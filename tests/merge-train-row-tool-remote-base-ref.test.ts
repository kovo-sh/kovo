/**
 * Real process: a merge-train registry row tool offloaded to a pool node (merge-train-manifest-conflict.mts
 * `runGeneratedJsonCheck` -> post-job-remote-offload.mts -> the real `pool-scheduler.mjs remote-exec` over PATH-shim
 * `ssh` / `scp` that run the "remote" side on this host) reads the caller's `KOVO_GATE_BASE_REF`, not the offload
 * snapshot the remote job script pins: a raised shrink-only baseline returns the check's real verdict (exit 1), a
 * clean twin passes, and the failing tool's stderr reaches the outcome detail. A base that does not resolve here
 * stays a fault (never a pass), and a generated-reset ledger line keeps every line of its reason.
 * Docker suites over the same route: tests/merge-train-docker-suite-*.test.ts.
 *
 * The same reset's shrink-only fence (ratchet-regen-fence.mts `fenceRatchetRegen`): a regen that both prunes and adds
 * keeps only its prunes, and a raised count or a new key is the batch's growth. A carried copy that is not JSON is a
 * defect (the reset skips it).
 *
 * The reset's seed (`seedShrinkOnlyCopy`, in-process): members' new keys carried, prunes winning, stale forks ignored.
 * The real-process reset over it: tests/merge-train-shrink-only-reset.test.ts and
 * tests/merge-train-shrink-only-seed-delta.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { formatGeneratedResetFailedLine } from '../scripts/lib/merge-train-generated-reset.mts'
import {
  fenceRatchetRegen,
  ratchetCopyDefect,
  ratchetRegenVerdict,
  seedShrinkOnlyCopy,
} from '../scripts/lib/ratchet-regen-fence.mts'
import { mainSha, NODE, ROOT, sandbox } from './helpers/docker-suite-rig.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

test('offloaded row check compares against the caller base, not the snapshot: a raised baseline is exit 1', t => {
  const { run } = sandbox(t, 2)
  const { out, stderr } = run()
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed', JSON.stringify(out))
  assert.deepEqual(out.exit, { kind: 'exited', code: 1 })
  // The tool's own stderr (not the transport's JSON or the attest line) names the cause.
  assert.match(out.detail ?? '', new RegExp(`stderr: baseline raised above ${mainSha}: n 1 -> 2`))
  assert.doesNotMatch(out.detail ?? '', /KOVO_ROW_TOOL_EXIT_/)
})

test('clean twin: the same offloaded check passes on an unraised baseline', t => {
  const { out } = sandbox(t, 1).run()
  const { output, ...rest } = out
  assert.deepEqual(rest, { kind: 'passed', node: NODE })
  assert.match(output ?? '', /^checked$/m)
})

test('a gate base that does not resolve here stays a setup fault on the remote: the tool never runs, never a pass', t => {
  const { out, stderr } = sandbox(t, 1).run({ KOVO_GATE_BASE_REF: 'no-such-base' })
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed')
  assert.deepEqual(out.exit, { kind: 'exited', code: 75 })
  assert.match(
    out.detail ?? '',
    /gate base unresolved: KOVO_GATE_BASE_REF no-such-base does not resolve/,
  )
  assert.doesNotMatch(out.detail ?? '', /checked/)
})

test('generated-reset ledger line keeps every line of a reason (the stderr tail after the exit)', () => {
  const line = formatGeneratedResetFailedLine(
    'x.json',
    'no_verdict: x check: exited 2\nbase unreadable\n',
  )
  assert.equal(
    line,
    'GENERATED_RESET_FAILED path=x.json reason=no_verdict: x check: exited 2 | base unreadable',
  )
})

test('a fenced regen that prunes and adds keeps only its prunes, and only when the row check passes', t => {
  const dir = mkdtempSync(join(tmpdir(), 'reset-fence-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'baseline.json')
  const doc = (keys: string[], cycles: string[]) =>
    `${JSON.stringify({ version: 1, allowedCycles: cycles, baselinedExports: keys }, null, 2)}\n`
  const pre = doc(['a', 'b', 'c'], ['x -> y -> x'])
  // The regen drops b, adds z, and writes the cycle from its other start node (the same member).
  const out = doc(['a', 'c', 'z'], ['y -> x -> y'])
  writeFileSync(file, out)
  const kept = fenceRatchetRegen(file, pre, pre, () => ({ kind: 'passed' }) as const)
  assert.deepEqual(kept, {
    kind: 'shrink-subset',
    growth: ['pre-regen: +baselinedExports ="z"', 'base: +baselinedExports ="z"'],
  })
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).baselinedExports, ['a', 'c'])
  writeFileSync(file, out)
  const failed = { kind: 'failed', detail: 'z is unwired' } as const
  const refused = fenceRatchetRegen(file, pre, pre, () => failed)
  assert.equal(refused.kind === 'growth' && refused.subsetCheck, failed)
  writeFileSync(file, doc(['a'], []))
  assert.deepEqual(
    fenceRatchetRegen(file, pre, pre, () => assert.fail('a pure prune needs no subset check')),
    { kind: 'shrink-only' },
  )
})

test('a carried copy that is not JSON is a defect; any JSON copy is not', () => {
  assert.match(ratchetCopyDefect('{') ?? '', /not JSON/)
  assert.equal(ratchetCopyDefect('{"allowed":["x"]}\n'), null)
})

test('seed: members new keys are carried, prunes win, stale forks and scalar rewrites are ignored', () => {
  const doc = (list: string[], name: string) => JSON.stringify({ list, name })
  const base = doc(['p', 'q', 's'], 'base')
  const members = [
    // m1 forked at base: adds r, prunes s, renames.
    { label: 'm1', fork: base, head: doc(['p', 'q', 'r'], 'x') },
    // m2 forked at an older main (o existed, q absent): prunes p only; main's own o / q changes stand.
    { label: 'm2', fork: doc(['o', 'p', 's'], 'base'), head: doc(['o', 's'], 'base') },
  ]
  const seeded = JSON.parse(seedShrinkOnlyCopy(base, members, () => true))
  assert.deepEqual(seeded, { list: ['q', 'r'], name: 'base' })
  // Admission refuses a new array member; nothing touched returns the base text verbatim.
  const refused = JSON.parse(seedShrinkOnlyCopy(base, members.slice(0, 1), () => false))
  assert.deepEqual(refused.list, ['p', 'q'])
  assert.equal(
    seedShrinkOnlyCopy(base, [{ label: 'm', fork: base, head: base }], () => true),
    base,
  )
})

test('a branch deleting a train-owned generated JSON is blamed (exit 1, ledgered on it alone), never a batch infra fault', t => {
  const dir = mkdtempSync(join(tmpdir(), 'generated-reset-one-sided-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gate = join(dir, 'gate')
  const env = {
    ...hermeticHostEnv(join(dir, 'host'), { KOVO_POOL_OFF: '1' }),
    KOVO_GATE_STATE_DIR: gate,
  }
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string) => (
    git('add', '-A'),
    git('commit', '-qm', msg),
    git('rev-parse', 'HEAD')
  )
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/unwired-baseline.json'), '{}\n')
  writeFileSync(join(repo, 'other.txt'), 'a\n')
  const base = commit('base')
  git('checkout', '-qb', 'agents/ok')
  writeFileSync(join(repo, 'other.txt'), 'b\n')
  commit('unrelated edit')
  git('checkout', '-qb', 'agents/del', base)
  git('rm', '-q', 'scripts/unwired-baseline.json')
  commit('delete the train-owned baseline')
  git('checkout', '-q', '--detach', 'agents/ok') // the composed tip: agents/ok + agents/del, refs untouched
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/del', 'agents/del')
  const tip = git('rev-parse', 'HEAD')
  const reset = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')
  const args = ['--repo', repo, '--base', base, '--tip', tip, '--branch', 'agents/ok']
  const r = spawnSync(process.execPath, [reset, ...args, '--branch', 'agents/del'], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stderr,
    /GENERATED_RESET_FAILED path=scripts\/unwired-baseline\.json reason=tracked only at base: agents\/del deletes it/,
  )
  const rows = readFileSync(join(gate, 'dispatch-rejections.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as { streams: string[] })
  assert.deepEqual(
    rows.map(x => x.streams),
    [['agents/del']],
  )
})

test('ratchetRegenVerdict: a new key or a raised count is growth over each copy it exceeds, a cut is not', () => {
  const doc = (files: Record<string, number>) => `${JSON.stringify({ files })}\n`
  const committed = doc({ 'core/x.ts': 5 })
  assert.deepEqual(ratchetRegenVerdict(doc({ 'core/x.ts': 3 }), committed, committed), {
    kind: 'shrink-only',
  })
  assert.deepEqual(
    ratchetRegenVerdict(
      doc({ 'core/x.ts': 6, 'core/z.ts': 1 }),
      committed,
      doc({ 'core/x.ts': 6 }),
    ),
    {
      kind: 'growth',
      growth: [
        'pre-regen: files core/x.ts 5 -> 6',
        'pre-regen: +files core/z.ts',
        'base: +files core/z.ts',
      ],
    },
  )
})
