/**
 * kovo-dispatch auto-repair escalation: a repair attempt that bounces with the SAME failure fingerprint
 * (status + failing checks / test files / conflict files) escalates the next attempt one routing tier
 * (Codex -> Opus high; Claude below high -> high) with an escalated brief; a different fingerprint keeps
 * the model; kernel rows keep --allow-kernel --kernel-review. Real git repo + worktree for the rebase and
 * the previous attempt's `git diff --stat` (<5s; only the worker and merge boundaries are stubbed).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const brief = await load('scripts/lib/kovo-dispatch-repair-brief.mts')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-repair-esc-'))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

const gateBounce = (check: string, test: string) => ({
  exit: 1,
  detail: 'merge-failed',
  merge: {
    exit: 1,
    line: 'merge-stream: GATE_FAILED — gate exited 1',
    summary: [
      `  FAIL        4.2s  static: ${check}`,
      `worker-gate: FAILED_PHASES=static: ${check}`,
      `  | node scripts/${check}.ts: FAIL ${test}`,
    ].join('\n'),
  },
})
const SHAPE = gateBounce('check-test-shape', 'tests/sys-contract-canary.test.ts')
const FLIP = gateBounce('check-verdict-flip', 'tests/sys-contract-canary.test.ts')
const ESCALATE_RE =
  /^\[kovo-dispatch\] REPAIR_ESCALATE stream=s from=(\S+) to=(\S+) fingerprint=[0-9a-f]{12}$/

describe('repair failure fingerprint + tier ladder', () => {
  it('fingerprints status + sorted checks / test files / conflicts, ignoring volatile timings', () => {
    const a = brief.repairFailureFingerprint(SHAPE)
    const timing = {
      ...SHAPE,
      merge: { ...SHAPE.merge, summary: SHAPE.merge.summary.replace('4.2', '9.9') },
    }
    assert.equal(brief.repairFailureFingerprint(timing).hash, a.hash)
    assert.notEqual(brief.repairFailureFingerprint(FLIP).hash, a.hash)
    assert.deepEqual(a.tests, ['tests/sys-contract-canary.test.ts'])
    assert.ok(a.checks.includes('check-test-shape'))
    const conflict = brief.repairFailureFingerprint({
      detail: 'merge-failed',
      merge: {
        line: 'CONFLICT (content): Merge conflict in src/b.ts\nCONFLICT (content): Merge conflict in a.ts',
      },
    })
    assert.deepEqual(conflict.conflicts, ['a.ts', 'src/b.ts'])
  })

  it('climbs Codex -> Opus high and Claude medium -> high, then stops at the top', () => {
    const isCodex = (m: string) => m.startsWith('sol')
    const up = (model: string | null, effort: string | null) =>
      brief.escalateRepairTier({ model, effort }, isCodex)
    assert.deepEqual(up('sol', null), { model: 'opus', effort: 'high' })
    assert.deepEqual(up('sol-fast', null), { model: 'opus', effort: 'high' })
    assert.deepEqual(up('opus', 'medium'), { model: 'opus', effort: 'high' })
    assert.equal(up('opus', 'high'), null)
    assert.equal(up('opus', null), null, 'implement default effort is already high')
    assert.equal(up(null, null), null)
  })
})

describe('runAutoRepair escalation', () => {
  const run = async (row: Rec, bounces: Rec[]) => {
    const say: string[] = []
    const calls: Array<{ prompt: string; model: string; effort: string | null }> = []
    const out = await dag.runAutoRepair(row, {
      attempts: 2,
      mainRedLocked: () => false,
      say: (l: string) => say.push(l),
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      remerge: async () => assert.fail('a gate bounce needs a worker'),
      redispatch: async (_r: unknown, prompt: string, _k: number, o: Rec) => {
        calls.push({ prompt, model: o.model, effort: o.effort })
        return {
          ...bounces[calls.length - 1],
          attemptDiff: ` tests/x.test.ts | 2 +-\n 1 file changed`,
        }
      },
    })
    return { out, say, calls }
  }

  it('same fingerprint twice -> attempt 2 runs Opus high with an escalated brief', async () => {
    const { out, say, calls } = await run(
      { stream: 's', branch: 'agents/s', model: 'sol', ...SHAPE },
      [SHAPE, SHAPE],
    )
    assert.equal(out.repaired, 2)
    assert.deepEqual(
      calls.map(c => [c.model, c.effort]),
      [
        ['sol', null],
        ['opus', 'high'],
      ],
    )
    const esc = say.map(l => ESCALATE_RE.exec(l)).filter(Boolean)
    assert.deepEqual(
      esc.map(m => [m![1], m![2]]),
      [['sol', 'opus:high']],
    )
    assert.doesNotMatch(calls[0].prompt, /Escalated repair/)
    assert.match(calls[1].prompt, /## Escalated repair \(sol -> opus:high\)/)
    assert.match(calls[1].prompt, /did NOT fix this bounce/)
    assert.match(calls[1].prompt, /- failing check: check-test-shape/)
    assert.match(calls[1].prompt, /- failing test: tests\/sys-contract-canary\.test\.ts/)
    assert.match(calls[1].prompt, /tests\/x\.test\.ts \| 2 \+-/)
  })

  it('a different fingerprint keeps the same model and logs no escalation', async () => {
    const { say, calls } = await run({ stream: 's', branch: 'agents/s', model: 'sol', ...SHAPE }, [
      FLIP,
      SHAPE,
    ])
    assert.deepEqual(
      calls.map(c => c.model),
      ['sol', 'sol'],
    )
    assert.equal(say.filter(l => l.includes('REPAIR_ESCALATE')).length, 0)
    assert.doesNotMatch(calls[1].prompt, /Escalated repair/)
  })
})

describe('repairMergeFailedRow escalation (real git rebase + diff summary)', () => {
  function stream() {
    const root = tmp()
    const repo = join(root, 'repo')
    const wt = join(root, 'wt')
    execFileSync('git', ['init', '-q', '-b', 'main', repo])
    git(repo, 'config', 'user.name', 't')
    git(repo, 'config', 'user.email', 't@t')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt)
    writeFileSync(join(wt, 'kernel.ts'), 'export const k = 1\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'kernel change')
    return { root, repo, wt }
  }

  it('a kernel row keeps --allow-kernel --kernel-review and escalates effort with the attempt diff', async () => {
    const { root, repo, wt } = stream()
    const said: string[] = []
    const dispatched: Rec[] = []
    const out = await dag.repairMergeFailedRow(
      { stream: 's', branch: 'agents/s', model: 'opus', ...SHAPE },
      {
        plan: {
          repoRoot: repo,
          baseSha: git(repo, 'rev-parse', 'main'),
          mergeLock: join(root, 'lock'),
          timeoutSec: null,
          pool: 'local',
          jobs: [
            {
              stream: 's',
              kernelReview: true,
              allowKernel: true,
              effort: 'medium',
              local: { worktree: wt },
            },
          ],
        },
        attempts: 2,
        env: {
          ...process.env,
          KOVO_TMPDIR: join(root, 'kt'),
          KOVO_GATE_STATE_DIR: join(root, 'gate'),
        },
        say: (l: string) => said.push(l),
        git: results.defaultGit,
        mergeDeps: {},
        dispatchRepair: async (o: Rec) => {
          dispatched.push({ ...o, prompt: readFileSync(o.jobs[0].promptFile, 'utf8') })
          const n = dispatched.length
          writeFileSync(join(wt, `fix-attempt-${n}.ts`), `export const f = ${n}\n`)
          git(wt, 'add', '-A')
          git(wt, 'commit', '-q', '-m', `repair ${n}`)
          return { rows: [{ stream: 's', ...SHAPE }] }
        },
      },
    )
    assert.equal(out.repaired, 2)
    assert.equal(dispatched.length, 2)
    const [first, second] = dispatched.map(d => d.jobs[0])
    for (const job of [first, second]) {
      assert.equal(job.model, 'opus')
      assert.equal(job.allowKernel, true)
      assert.equal(job.kernelReview, true)
    }
    assert.equal(first.effort, 'medium')
    assert.equal(second.effort, 'high')
    assert.ok(said.some(l => ESCALATE_RE.exec(l)?.slice(1).join(' ') === 'opus:medium opus:high'))
    assert.match(dispatched[1].prompt, /did NOT fix this bounce/)
    assert.match(dispatched[1].prompt, /fix-attempt-1\.ts/, "previous attempt's diff summary")
  })

  it('an escalated codex job drops its codex serviceTier and gains a Claude effort', async () => {
    const { root, repo, wt } = stream()
    const jobs: Rec[] = []
    await dag.repairMergeFailedRow(
      { stream: 's', branch: 'agents/s', model: 'sol', ...SHAPE },
      {
        plan: {
          repoRoot: repo,
          baseSha: git(repo, 'rev-parse', 'main'),
          mergeLock: join(root, 'lock'),
          timeoutSec: null,
          pool: 'local',
          jobs: [{ stream: 's', serviceTier: 'fast', local: { worktree: wt } }],
        },
        attempts: 2,
        env: {
          ...process.env,
          KOVO_TMPDIR: join(root, 'kt'),
          KOVO_GATE_STATE_DIR: join(root, 'gate'),
        },
        say: () => {},
        git: results.defaultGit,
        mergeDeps: {},
        dispatchRepair: async (o: Rec) => (
          jobs.push(o.jobs[0]),
          { rows: [{ stream: 's', ...SHAPE }] }
        ),
      },
    )
    assert.deepEqual(
      jobs.map(j => [j.model, j.serviceTier ?? null, j.effort ?? null, j.kernelReview ?? false]),
      [
        ['sol', 'fast', null, false],
        ['opus', null, 'high', false],
      ],
    )
  })
})
