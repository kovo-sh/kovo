/**
 * 5-tier implement auto-escalation (scripts/lib/kovo-dispatch-escalation.mts) — Rung 1, zero live LLM calls.
 *
 * In-process: the walker's same-tier AUTH_MISSING sibling retry, batch cooldown, ladder end and exit-42 handoff
 * proof against a scripted executor (a healthy remote sibling needs a real ssh node).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { formatAuthMissingAlert } from '../scripts/lib/dispatch-claude-auth.mts'
import * as agy from '../scripts/lib/dispatch-agy.mts'
import * as esc from '../scripts/lib/kovo-dispatch-escalation.mts'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

type Row = {
  stream: string
  model?: string
  node?: string | null
  exit: number
  detail?: string | null
}

/** Scripted executor: each call returns the next row for the job's model + node set. */
function scripted(
  outcomes: Array<(job: { model: string }, nodes: string[] | null) => Partial<Row>>,
) {
  const seen: Array<{ model: string; pool: string; nodes: string[] | null }> = []
  const lines: string[] = []
  const registry = [{ name: 'local', local: true }, { name: 'kw-a' }, { name: 'kw-b' }]
  const run = esc.createAutoEscalation({
    execute: async (_plan, opts, deps) => {
      const job = opts.jobs[0]
      const nodes = deps.poolNodes ? deps.poolNodes.map(n => n.name) : null
      seen.push({ model: job.model, pool: opts.pool, nodes })
      const next = outcomes.shift()
      assert.ok(next, `unexpected extra dispatch of ${job.model}`)
      const row = {
        stream: job.stream,
        model: job.model,
        node: 'local',
        exit: 0,
        ...next(job, nodes),
      }
      return { exitCode: row.exit, rows: [row] }
    },
    planFor: opts => ({
      jobs: opts.jobs.map(j => ({ stream: j.stream, placement: { pinnedLocal: null } })),
    }),
    registry: () => registry,
    handoffPath: () => null,
    cyberReady: () => false,
    say: l => lines.push(l),
  })
  const job = (model: string, extra = {}) => ({
    stream: 's',
    model,
    mode: 'implement',
    promptFile: '/dev/null',
    ...extra,
  })
  const dispatch = (model: string, extra = {}) => {
    const opts = { jobs: [job(model, extra)], pool: 'auto' }
    return run({ jobs: [] }, opts, {})
  }
  return { dispatch, seen, lines }
}

describe('escalation walker (in-process, scripted executor)', () => {
  it('AUTH_MISSING retries the same tier on a healthy sibling first; the cooled node stays out for the run', async () => {
    const authMissing = { exit: 77, node: 'kw-a' }
    const s = scripted([() => authMissing, () => ({ node: 'kw-b' }), () => ({})])
    const first = await s.dispatch('opus')
    assert.equal(first.exitCode, 0)
    assert.equal(first.rows[0].model, 'opus', 'no tier change when a sibling is healthy')
    assert.deepEqual(s.seen.slice(0, 2), [
      { model: 'opus', pool: 'auto', nodes: null },
      { model: 'opus', pool: 'remote', nodes: ['kw-b'] },
    ])
    assert.ok(s.lines.includes(formatAuthMissingAlert({ node: 'kw-a', model: 'opus' })))
    assert.ok(!s.lines.some(l => l.includes('AUTO_ESCALATE')))
    await s.dispatch('opus') // a later DAG node of the same run
    assert.deepEqual(s.seen[2].nodes, ['local', 'kw-b'], 'kw-a stays cooled for the batch')
  })

  it('every sibling logged out too: each is cooled, then the job falls forward one tier', async () => {
    const s = scripted([
      () => ({ exit: 77, node: 'kw-a' }),
      () => ({ exit: 77, node: 'kw-b' }),
      () => ({ exit: 77, node: 'local' }),
      () => ({}),
    ])
    const res = await s.dispatch('opus')
    assert.equal(res.exitCode, 0)
    assert.deepEqual(
      s.seen.map(x => [x.model, x.pool]),
      [
        ['opus', 'auto'],
        ['opus', 'remote'],
        ['opus', 'local'],
        ['sol-fast', 'auto'],
      ],
    )
    assert.ok(
      s.lines.some(l => /AUTH_MISSING_NO_SIBLING job=s model=opus cooled=kw-a,kw-b,local/.test(l)),
    )
    assert.ok(
      s.lines.includes(
        '[kovo-dispatch] AUTO_ESCALATE job=s from=opus to=sol-fast reason=auth-missing',
      ),
    )
  })

  it('opt-outs and non-implement modes never escalate; the ladder ends at opencode (local)', async () => {
    const handoff = { exit: 42 }
    for (const extra of [{ autoEscalate: false }, { mode: 'review' }, { mode: 'research' }]) {
      const s = scripted([() => handoff])
      assert.equal((await s.dispatch('opus', extra)).exitCode, 42)
      assert.equal(s.seen.length, 1)
    }
    const end = scripted([() => handoff, () => handoff])
    const res = await end.dispatch('neon')
    assert.equal(res.exitCode, 42)
    assert.deepEqual(end.seen.at(-1), { model: 'opencode', pool: 'local', nodes: null })
    assert.ok(
      end.lines.some(l => /AUTO_ESCALATE_STOP job=s model=opencode .*ladder-exhausted/.test(l)),
    )
    const off = scripted([() => handoff])
    assert.equal((await off.dispatch('fable')).exitCode, 42)
    assert.ok(
      off.lines.some(l => /AUTO_ESCALATE_STOP job=s model=fable .*off-ladder-model/.test(l)),
    )
  })

  it('classifies only structured provider-side codes; gate / code failures stay ordinary', () => {
    const classify = (row: Row, log = '', verdict = 'genuine-safety-stop') =>
      esc.classifyEscalationTrigger(row, { handoffVerdict: () => verdict, logText: () => log })
    const done = (reason: string, status = 'error') =>
      `[dispatch-codex] DONE status=${status} exit=1 backend=codex mode=implement reason=${reason} log=-`
    assert.deepEqual(classify({ stream: 's', exit: 42 }, '', 'fallback-credit'), {
      kind: 'fall-forward',
      reason: 'provider-capacity',
    })
    assert.equal(
      classify({ stream: 's', exit: 3, detail: 'quota-gated:r305_only' }).kind,
      'fall-forward',
    )
    assert.equal(classify({ stream: 's', exit: 3, detail: 'pool-wait' }).kind, 'none')
    assert.equal(classify({ stream: 's', exit: 77 }).kind, 'auth-missing')
    assert.equal(
      classify({ stream: 's', exit: 1 }, done('codex-turn-failed:hardware_key_gate')).kind,
      'hardware-key-gate',
    )
    assert.equal(classify({ stream: 's', exit: 1 }, done('requires_codex')).kind, 'fall-forward')
    for (const ordinary of ['codex-commit:git-add-failed', 'codex-stdin:EPIPE', 'aborted']) {
      assert.equal(classify({ stream: 's', exit: 1 }, done(ordinary)).kind, 'none', ordinary)
    }
    assert.equal(classify({ stream: 's', exit: 1, detail: 'merge-failed' }).kind, 'none')
    assert.equal(classify({ stream: 's', exit: 0 }, done('codex-turn-failed')).kind, 'none')
    assert.equal(esc.nextLadderModel('sol-fast'), 'sol-6')
    assert.equal(esc.nextLadderModel('opencode'), null)
    assert.equal(
      esc.escalatedJob({ stream: 's', model: 'sol-6', mode: 'implement' }, 'neon')
        .allowGeminiImplement,
      undefined,
      'escalation never grants the Gemini opt-in: the recorded Codex proof admits neon',
    )
    assert.deepEqual(esc.AUTO_ESCALATE_LADDER, ['opus', 'sol-fast', 'sol-6', 'neon', 'opencode'])
  })

  it('the opus -> sol-fast -> sol-6 -> neon walk appends each failed Codex rung to the exit-42 handoff', async () => {
    const wt = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-esc-proof-')))
    tmpRoots.push(wt)
    const path = join(wt, '.kovo-handoff.json')
    const stop = { schemaVersion: 2, stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 }
    writeFileSync(path, JSON.stringify(stop))
    const lines: string[] = []
    const seen: string[] = []
    const failed =
      '[dispatch-codex] DONE status=error exit=1 backend=codex reason=codex-turn-failed'
    const run = esc.createAutoEscalation({
      execute: async (_plan, opts) => {
        const job = opts.jobs[0]
        seen.push(job.model)
        if (job.model === 'neon') {
          const refusal = agy.geminiDispatchRefusal(job, wt, null)
          assert.equal(refusal, null, 'neon admitted by the recorded proof')
        }
        const exit = job.model === 'opus' ? 42 : job.model === 'neon' ? 0 : 1
        const log = join(wt, `${job.model}.log`)
        writeFileSync(log, exit === 1 ? failed : '')
        return { exitCode: exit, rows: [{ stream: job.stream, model: job.model, exit, log }] }
      },
      planFor: opts => ({ jobs: opts.jobs.map(j => ({ stream: j.stream })) }),
      registry: () => [{ name: 'local', local: true }],
      handoffPath: () => path,
      cyberReady: () => false,
      say: l => lines.push(l),
    })
    const neon = { stream: 's', mode: 'implement', model: 'neon' }
    assert.match(String(agy.geminiDispatchRefusal(neon, wt, null)), /codex-attempts-missing/)
    const job = { stream: 's', model: 'opus', mode: 'implement', promptFile: '/dev/null' }
    const res = await run({ jobs: [] }, { jobs: [job], pool: 'local' }, {})
    assert.equal(res.exitCode, 0)
    assert.deepEqual(seen, ['opus', 'sol-fast', 'sol-6', 'neon'])
    const record = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(record.stopKind, 'safety_stop')
    assert.deepEqual(
      record.codexAttempts.map((a: Record<string, unknown>) => [a.model, a.exit, a.reason]),
      [
        ['sol-fast', 1, 'provider-turn-failed:codex-turn-failed'],
        ['sol-6', 1, 'provider-turn-failed:codex-turn-failed'],
      ],
    )
    assert.ok(record.codexAttempts.every((a: { ts: string }) => !Number.isNaN(Date.parse(a.ts))))
    assert.equal(lines.filter(l => l.includes('CODEX_ATTEMPT_RECORDED')).length, 2)
  })
})
