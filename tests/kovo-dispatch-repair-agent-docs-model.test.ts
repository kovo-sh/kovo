/**
 * kovo-dispatch auto-repair on an agent-docs-only lease (AGENTS.md / CLAUDE.md / .agents/**): a repeated identical
 * bounce keeps the Gemini Neon author tier (REPAIR_ESCALATE_HELD, never Opus/Codex, which could never pass
 * check-agent-docs-author), and a bounce whose failing files all lie outside the lease spends no repair attempt
 * (`repair-skipped-out-of-lease`). A code job still escalates as before. Only worker/merge boundaries are stubbed.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const brief = await load('scripts/lib/kovo-dispatch-repair-brief.mts')

const DOC = '.agents/skills/handoff/SKILL.md'
const gateBounce = (extra: string) => ({
  exit: 1,
  detail: 'merge-failed',
  merge: {
    exit: 1,
    line: 'merge-stream: GATE_FAILED — gate exited 1',
    summary: [
      '  FAIL        4.2s  static: check-test-shape',
      'worker-gate: FAILED_PHASES=static: check-test-shape',
      `  | node scripts/check-test-shape.ts: FAIL tests/sys-contract-canary.test.ts ${extra}`,
    ].join('\n'),
  },
})
const preEnqueueBounce = {
  exit: 1,
  detail: 'merge-failed',
  merge: {
    exit: 1,
    line: 'pre-enqueue: FAIL reason=fast-test elapsed_ms=812',
    preEnqueueReason: 'fast-test',
    summary: [
      '[kovo-dispatch] PRE_ENQUEUE_FAIL job=s reason=fast-test selected=2 elapsed_ms=812 ' +
        'failed=tests/a-runtime.test.ts,tests/b-runtime.test.ts first_error="node: bad option"',
      'worker-gate: FAILED_PHASES=fast behavioral suites',
      '-- FAIL fast behavioral suites (last 1 log lines)',
      '   | node: bad option: --experimental-strip-types',
    ].join('\n'),
  },
}

const run = async (row: Rec, bounces: Rec[], deps: Rec) => {
  const say: string[] = []
  const calls: Array<{ model: string; effort: string | null }> = []
  const out = await dag.runAutoRepair(row, {
    attempts: 2,
    mainRedLocked: () => false,
    say: (l: string) => say.push(l),
    rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    remerge: async () => assert.fail('a gate bounce needs a worker'),
    redispatch: async (_r: unknown, _p: string, _k: number, o: Rec) => {
      calls.push({ model: o.model, effort: o.effort })
      return { ...bounces[calls.length - 1], attemptDiff: null }
    },
    ...deps,
  })
  return { out, say, calls }
}
const known = (files: string[]) => () => ({ kind: 'known', files })

describe('auto-repair on an agent-docs-only lease', () => {
  it('a repeated identical bounce keeps the Neon tier (REPAIR_ESCALATE_HELD, never Opus)', async () => {
    const bounce = gateBounce(`(reads ${DOC})`)
    const { out, say, calls } = await run(
      { stream: 's', branch: 'agents/s', model: 'neon-low', ...bounce },
      [bounce, bounce],
      { lease: ['.agents/**'], branchFiles: known([DOC]) },
    )
    assert.equal(out.repaired, 2)
    assert.deepEqual(
      calls.map(c => c.model),
      ['neon-low', 'neon-low'],
    )
    assert.ok(
      say.some(l => /^\[kovo-dispatch\] REPAIR_ESCALATE_HELD stream=s tier=neon-low /.test(l)),
    )
    assert.ok(!say.some(l => / REPAIR_ESCALATE stream=/.test(l)))
  })

  it('failures only in unrelated files spend no attempt and settle repair-skipped-out-of-lease', async () => {
    const { out, say, calls } = await run(
      { stream: 's', branch: 'agents/s', model: 'neon-low', ...preEnqueueBounce },
      [],
      { lease: ['AGENTS.md', '.agents/**'], branchFiles: known([DOC]) },
    )
    assert.equal(calls.length, 0)
    assert.equal(out.detail, brief.REPAIR_SKIPPED_OUT_OF_LEASE)
    assert.equal(out.detail, 'repair-skipped-out-of-lease')
    assert.equal(out.exit, 1)
    assert.equal(out.repaired, 0)
    assert.ok(
      say.some(l =>
        l.includes(
          'AUTO_REPAIR_STOP job=s reason=repair-skipped-out-of-lease ' +
            'files=tests/a-runtime.test.ts,tests/b-runtime.test.ts',
        ),
      ),
    )
  })

  it('keeps the repair when branch files are unknown or appear in the failure', async () => {
    const unknown = () => ({ kind: 'unknown' })
    for (const branchFiles of [unknown, known(['.agents/skills/x/SKILL.md'])]) {
      const bounce =
        branchFiles === unknown ? preEnqueueBounce : gateBounce('(.agents/skills/x/SKILL.md)')
      const { calls } = await run(
        { stream: 's', branch: 'agents/s', model: 'neon-low', ...bounce },
        [{ exit: 0, detail: null }],
        { lease: ['.agents/**'], branchFiles },
      )
      assert.deepEqual(
        calls.map(c => c.model),
        ['neon-low'],
      )
    }
  })
})

describe('auto-repair on a code lease (unchanged)', () => {
  it('a repeated identical bounce still escalates Codex -> Opus high; out-of-lease files still repair', async () => {
    const { calls, say } = await run(
      { stream: 's', branch: 'agents/s', model: 'sol', ...preEnqueueBounce },
      [preEnqueueBounce, preEnqueueBounce],
      { lease: ['scripts/lib/x.mjs'], branchFiles: known(['scripts/lib/x.mjs']) },
    )
    assert.deepEqual(
      calls.map(c => [c.model, c.effort]),
      [
        ['sol', null],
        ['opus', 'high'],
      ],
    )
    assert.ok(say.some(l => / REPAIR_ESCALATE stream=s from=sol to=opus:high /.test(l)))
  })

  it('agentDocsOnlyLease reuses the Neon-only gate classifier', () => {
    assert.equal(brief.agentDocsOnlyLease(['AGENTS.md', 'CLAUDE.md', '.agents/**']), true)
    assert.equal(brief.agentDocsOnlyLease(['.agents/**', 'scripts/x.mts']), false)
    assert.equal(brief.agentDocsOnlyLease([]), false)
    assert.equal(brief.agentDocsOnlyLease(null), false)
  })
})
