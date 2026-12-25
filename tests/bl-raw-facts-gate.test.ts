/**
 * RAW_FACTS_JUSTIFICATION_MISSING (scripts/lib/raw-facts-brief-gate.mts): an `implement` brief touching a host
 * reasoning dir states what it deletes or why raw host facts + LLM reasoning are not enough. Driven through the real
 * scripts/check-worker-brief.mjs and scripts/kovo-dispatch.mjs CLIs, plus the machine-generated brief writers.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import type { FlakyTestRow } from '../scripts/lib/flaky-test-ledger.mts'
import { autoRepairBrief } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { resolverBrief } from '../scripts/lib/kovo-dispatch-target-branch.mts'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { rawFactsFindings } from '../scripts/lib/raw-facts-brief-gate.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

// One at a time: these siblings load check-worker-brief.mjs by `require` or by `await import`, which race in one graph.
const { buildOrphanRepairBrief } = await import('../scripts/lib/merge-train-orphan-brief.mts')
const { buildHealPrompt } = await import('../scripts/lib/ci-heal-prompt.mts')
const { briefLintSkip } = await import('../scripts/lib/coord-backlog-drainer-brief.mts')
const { buildFlakyBrief } = await import('../scripts/lib/flaky-test-dispatch.mts')

const REPO = resolve(import.meta.dirname, '..')
const CODE = 'RAW_FACTS_JUSTIFICATION_MISSING'
const LINE = 'Raw-Facts / Subtraction: deletes the route ranking table; the model reads raw facts.'
const ENGINE = 'src/server/engine/widget.ts'
const dir = mkdtempSync(join(tmpdir(), 'kovo-raw-facts-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_POOL_OFF: '1' }

let seq = 0
const file = (name: string, text: string) => {
  const path = join(dir, `${(seq += 1)}-${name}`)
  writeFileSync(path, text)
  return path
}
const leased = (paths: readonly string[], ...extra: string[]) =>
  [
    '# Stream: widget',
    '',
    '## Goal',
    'Ship the widget.',
    ...extra,
    '',
    '## File Lease',
    ...paths.map(p => `- \`${p}\``),
    '',
  ].join('\n')
const lint = (t: TestContext, text: string, ...args: string[]) =>
  spawnAsync(
    t,
    process.execPath,
    [join(REPO, 'scripts/check-worker-brief.mjs'), file('brief.md', text), ...args],
    { cwd: REPO, env, signal: t.signal },
  )
const dispatch = (t: TestContext, ...args: string[]) =>
  spawnAsync(t, process.execPath, [join(REPO, 'scripts/kovo-dispatch.mjs'), ...args, '--dry-run'], {
    cwd: REPO,
    env,
    signal: t.signal,
  })

describe('check-worker-brief CLI', () => {
  test('a scope lease or reference without the line fails, with it passes', async t => {
    const briefs = [
      ENGINE,
      'src/server/discovery/**',
      'src/server/verify/coding-prove/x.ts',
      'src/server/**',
    ].map(
      p =>
        (...extra: string[]) =>
          leased([p], ...extra),
    )
    briefs.push((...extra) => ['# Stream', `Change \`${ENGINE}\`.`, ...extra, ''].join('\n'))
    await Promise.all(
      briefs.map(async brief => {
        const [missing, present] = await Promise.all([lint(t, brief()), lint(t, brief('', LINE))])
        assert.equal(missing.status, 1, missing.stderr)
        assert.match(missing.stderr, new RegExp(CODE))
        assert.equal(present.status, 0, present.stderr)
      }),
    )
  })

  test('read-only modes and out-of-scope leases pass without the line', async t => {
    const prose = `Do not edit \`${ENGINE}\`.`
    const exempt = [
      ...['research', 'review', 'ops'].map(m => lint(t, leased([ENGINE]), '--mode', m)),
      ...[
        'tests/widget.test.ts',
        'scripts/widget.mts',
        '.agents/rules/widget.md',
        'src/server/kernel/widget.ts',
      ].map(p => lint(t, leased([p], prose))),
    ]
    for (const r of await Promise.all(exempt)) assert.equal(r.status, 0, r.stderr)
    assert.equal((await lint(t, leased([ENGINE]), '--mode', 'bogus')).status, 2)
  })
})

describe('kovo-dispatch --dry-run', () => {
  test('exits 2 on a missing line, even waived or known only from the DAG lease; research passes', async t => {
    const one = (...args: string[]) => ['--stream', 'raw-facts', '--prompt-file', ...args]
    const missing = file('missing.md', leased([ENGINE]))
    const manifest = file(
      'dag.json',
      JSON.stringify([
        { stream: 'raw-facts', promptFile: file('plain.md', '# Widget\n'), lease: [ENGINE] },
      ]),
    )
    const [waived, dag, present, research] = await Promise.all([
      dispatch(t, ...one(missing, '--allow-raw-security-terms')),
      dispatch(t, '--dag', manifest),
      dispatch(t, ...one(file('ok.md', leased([ENGINE], '', LINE)))),
      dispatch(t, ...one(missing, '--mode', 'research')),
    ])
    for (const r of [waived, dag]) {
      assert.equal(r.status, 2, r.stderr)
      assert.match(r.stdout + r.stderr, new RegExp(CODE))
    }
    assert.equal(present.status, 0, present.stderr)
    assert.equal(research.status, 0, research.stderr)
  })
})

describe('justification line and generated briefs', () => {
  const missing = (text: string) =>
    rawFactsFindings(text, { mode: 'implement', lease: [ENGINE] }).length > 0

  test('an empty, placeholder, template or fenced line does not count; list and bold markup does', () => {
    const label = 'Raw-Facts / Subtraction:'
    for (const bad of [label, `${label} TBD`, `${label} <what is deleted>`, `~~~\n${LINE}\n~~~`])
      assert.ok(missing(`# Widget\n\n${bad}\n`), bad)
    for (const ok of [`- ${LINE}`, `**${label}** deletes the table`, `## ${LINE}`])
      assert.ok(!missing(`# Widget\n\n${ok}\n`), ok)
  })

  test('machine-generated implement briefs carry the line', () => {
    const upstream = { ref: 'main', sha: 'a'.repeat(40) }
    const failure = { summary: `${ENGINE}: error` }
    const orphan = { branch: 'agents/x', stream: 'x', sha: 'b'.repeat(40), status: 'GATE_FAILED' }
    const repair = autoRepairBrief(`# Repair\n\nFix \`${ENGINE}\`.`, {
      stream: 'x',
      branch: 'agents/x',
      originalPromptFile: null,
      repo: REPO,
      say: () => {},
    })
    assert.equal(repair.kind, 'brief')
    const briefs = [
      repair.kind === 'brief' ? repair.text : '',
      resolverBrief({ ref: 'x', upstream, files: [ENGINE], kernelFiles: [] } as Parameters<
        typeof resolverBrief
      >[0]),
      buildOrphanRepairBrief({ ...orphan, failure } as unknown as QueueEntry, {
        tail: '',
        kernelFiles: [],
      }),
      buildFlakyBrief(
        { test: 'tests/x.test.ts', origin: 'flake_ledger', cases: [] } as unknown as FlakyTestRow,
        'fix-flaky-x',
      ),
      buildHealPrompt({
        dossier: { runId: '1', headSha: 'c', url: '', failedJobs: [], suspectCommits: [] },
        attempt: 1,
        maxAttempts: 3,
        branch: 'main',
        stream: 'x',
      }),
    ]
    for (const b of briefs) assert.ok(!missing(b), b)
  })

  test('the drainer lints a synthesized row clean and holds an authored brief without the line', () => {
    const item = {
      id: 'x',
      files: [ENGINE],
      summary: 'Widget.',
      source: 'test',
      track: 'recall',
    } as unknown as BacklogItem
    assert.equal(briefLintSkip(item, true), null)
    const authored = { ...item, briefPath: file('authored.md', '# Widget\n') }
    assert.match(briefLintSkip(authored, true)?.reason ?? '', new RegExp(CODE))
  })
})
