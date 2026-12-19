// FIX-NO-COMMITS a: soft-lease brief heading + `SOFT_LEASE_WIDENED` token, `LEASE_WIDEN:` parsing (plain + bold) on
// non-`fix-p0-*` streams, the single auto-widen retry on non-hard-fenced paths, and the fail-closed hard-fence
// escalation (kernel / parity / agent docs) with a structured `LEASE_WIDEN_HARD_FENCE` line.

import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { injectLeaseSectionIntoPrompt } from '../scripts/lib/dispatch-lease-prompt-inject.mts'
import {
  type LeaseWidenRerun,
  decideLeaseWiden,
  isHardFencedPath,
  retryLeaseWiden,
} from '../scripts/lib/kovo-dispatch-lease-widen.mts'
import { noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import { parseLeaseWidenRequest } from '../scripts/lib/post-merge-review-p0.mts'

describe('soft-lease brief section', () => {
  it('non-kernel streams get the soft-lease heading, the SOFT_LEASE_WIDENED token and the hard-fence rule', () => {
    const r = injectLeaseSectionIntoPrompt({
      promptText: 'Do X.',
      lease: ['scripts/a.mts'],
      allowKernel: false,
    })
    assert.equal(r.kind, 'injected')
    assert.match(r.promptText, /^## File Area Hint \(Soft Lease; Hard Fence Below\)$/m)
    assert.doesNotMatch(r.promptText, /Strictly Scoped File Lease/)
    assert.match(r.promptText, /`SOFT_LEASE_WIDENED`/)
    assert.doesNotMatch(r.promptText, /LEASE_SOFT_HINT_EXTENDED/)
    assert.match(r.promptText, /does NOT forbid directly coupled callers, tests/)
    assert.match(
      r.promptText,
      /Only when a HARD-FENCED file is required: stop .*`LEASE_WIDEN: <repo-relative path>`/,
    )
    for (const g of [
      'src/server/kernel/**',
      'tests/parity/**',
      '.agents/**',
      'AGENTS.md',
      'CLAUDE.md',
    ])
      assert.ok(r.promptText.includes(`\`${g}\``), g)
  })

  it('kernel-leased streams keep the strict heading; re-injection replaces the host section in place', () => {
    const k = injectLeaseSectionIntoPrompt({
      promptText: 'Do X.',
      lease: ['src/server/kernel/a.ts'],
      allowKernel: true,
    })
    assert.match(k.promptText, /^## Strictly Scoped File Lease \(Host-Injected from DAG\)$/m)
    const once = injectLeaseSectionIntoPrompt({
      promptText: 'Do X.',
      lease: ['scripts/a.mts'],
      allowKernel: false,
    })
    const twice = injectLeaseSectionIntoPrompt({
      promptText: once.promptText,
      lease: ['scripts/a.mts'],
      allowKernel: false,
    })
    assert.equal(twice.kind, 'deduplicated')
    assert.equal(twice.promptText.match(/^## File Area Hint/gm)?.length, 1)
  })
})

describe('LEASE_WIDEN parsing', () => {
  it('reads plain, bulleted, backticked and bold requests', () => {
    const text = [
      'Stopped: needs more files.',
      'LEASE_WIDEN: scripts/a.mts',
      '- `LEASE_WIDEN: scripts/b.mts`',
      '**LEASE_WIDEN: scripts/c.mts**',
      '**LEASE_WIDEN:** `scripts/d.mts`, scripts/e.mts',
    ].join('\n')
    assert.deepEqual(parseLeaseWidenRequest(text), {
      kind: 'requested',
      paths: ['scripts/a.mts', 'scripts/b.mts', 'scripts/c.mts', 'scripts/d.mts', 'scripts/e.mts'],
    })
    assert.deepEqual(parseLeaseWidenRequest('no request here'), { kind: 'none' })
  })

  it('hard fence covers kernel, parity and agent docs (files and directories), nothing else', () => {
    for (const p of [
      'src/server/kernel/x.ts',
      './tests/parity/a.test.ts',
      'AGENTS.md',
      '.agents/rules/r.md',
      'src/server/kernel',
      '.agents',
    ])
      assert.ok(isHardFencedPath(p), p)
    for (const p of ['scripts/lib/a.mts', 'src/server/kernel-adjacent.ts', 'tests/a.test.ts'])
      assert.ok(!isHardFencedPath(p), p)
  })
})

type Job = { stream: string; promptFile: string; mode: string }
type Node = { id: string; kind: 'job'; job?: Job; lease?: string[] }
type Opts = { jobs: Job[]; dag?: Node[] | null; noLeaseWidenRetry?: boolean }
type Row = { stream: string; mode: string; exit: number; detail: string | null; log: string | null }

function fixture(t: TestContext, resultText: string, stream = 'feat-a') {
  // The row detail comes from the real producer (job-done -> classifyNoCommits -> noCommitsResult), never a literal.
  const request = parseLeaseWidenRequest(resultText)
  const produced = noCommitsResult(
    request.kind === 'requested'
      ? { kind: 'blocked_lease', requestedPaths: request.paths }
      : { kind: 'empty_unexpected', reason: 'no stop marker in the final result' },
  )
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kd-lease-widen-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  mkdirSync(join(repo, 'src', 'server', 'kernel'), { recursive: true })
  const promptFile = join(root, 'brief.md')
  writeFileSync(promptFile, 'Original brief.\n')
  const job: Job = { stream, promptFile, mode: 'implement' }
  const node: Node = { id: stream, kind: 'job', job, lease: ['scripts/lib/a.mts'] }
  const opts: Opts = { jobs: [job], dag: [node, { id: 'other', kind: 'job', lease: ['x.ts'] }] }
  const row: Row = {
    stream,
    mode: 'implement',
    exit: produced.exit,
    detail: produced.detail,
    log: '/logs/feat.log',
  }
  const lines: string[] = []
  const reruns: Opts[] = []
  const deps = {
    repo,
    briefDir: join(root, 'briefs'),
    readResult: (log: string) => {
      assert.equal(log, '/logs/feat.log')
      return { kind: 'result' as const, text: resultText }
    },
    inLease: (f: string, lease: readonly string[]) => lease.includes(f),
    readPrompt: (f: string) => readFileSync(f, 'utf8'),
    lintBrief: () => true,
    say: (l: string) => lines.push(l),
    rerun: async (o: Opts): Promise<LeaseWidenRerun<Row>> => {
      reruns.push(o)
      return { kind: 'row', row: { ...row, exit: 0, detail: null } }
    },
  }
  return { opts, row, deps, lines, reruns, node }
}

describe('decideLeaseWiden keys on the typed blocked_lease outcome', () => {
  const deps = {
    repo: '/nonexistent',
    readResult: () => ({ kind: 'result' as const, text: 'LEASE_WIDEN: src/server/kernel/k.ts\n' }),
    inLease: () => false,
  }
  const row = (detail: string | null) => ({
    stream: 'feat-a',
    mode: 'implement',
    detail,
    log: '/l',
  })
  it('fires on the producer detail and ignores every other no-commits outcome', () => {
    const blocked = noCommitsResult({
      kind: 'blocked_lease',
      requestedPaths: ['src/server/kernel/k.ts'],
    })
    assert.equal(decideLeaseWiden(row(blocked.detail), [], deps).kind, 'hard-fence')
    for (const other of [
      noCommitsResult({
        kind: 'already_on_main',
        verifiedBy: 'merge_resolved_to_main',
        tip: 'abc',
      }),
      noCommitsResult({ kind: 'blocked_missing_prereq', missing: ['x.ts'] }),
      noCommitsResult({ kind: 'empty_unexpected', reason: 'none' }),
    ])
      assert.equal(decideLeaseWiden(row(other.detail), [], deps).kind, 'not-applicable')
    assert.equal(decideLeaseWiden(row(null), [], deps).kind, 'not-applicable')
  })
})

describe('retryLeaseWiden', () => {
  it('re-dispatches a non-P0 stream once with the widened lease and the host retry section', async t => {
    const f = fixture(t, 'Blocked.\n**LEASE_WIDEN: scripts/lib/b.mts**\n')
    const r = await retryLeaseWiden([f.row], f.opts, f.deps)
    assert.equal(r.changed, true)
    assert.deepEqual(r.rows, [{ ...f.row, exit: 0, detail: null, retried: 'lease-widen' }])
    assert.equal(f.reruns.length, 1)
    const o = f.reruns[0]!
    assert.equal(o.noLeaseWidenRetry, true)
    assert.equal(o.jobs.length, 1)
    const retried = o.dag!.find(n => n.id === 'feat-a')!
    assert.equal(
      retried.job,
      o.jobs[0],
      'the retry node and job stay the same object (autoMerge lookup)',
    )
    assert.deepEqual(retried.lease, ['scripts/lib/a.mts', 'scripts/lib/b.mts'])
    assert.deepEqual(o.dag![1], f.opts.dag![1], 'other DAG nodes are untouched')
    const brief = readFileSync(o.jobs[0]!.promptFile, 'utf8')
    assert.match(brief, /^Original brief\.\n\n## Lease-widened retry on stream `feat-a`/)
    assert.match(brief, /- `scripts\/lib\/b\.mts`/)
    assert.deepEqual(f.lines, [
      '[kovo-dispatch] LEASE_WIDEN_RETRY job=feat-a added=scripts/lib/b.mts (1/1)',
      '[kovo-dispatch] LEASE_WIDEN_RETRY_DONE job=feat-a exit=0',
    ])
    // The retry itself never widens again (single retry, no loop).
    const again = await retryLeaseWiden([f.row], o, f.deps)
    assert.deepEqual([again.changed, f.reruns.length], [false, 1])
  })

  it('refuses hard-fenced requests fail closed and names every requested path', async t => {
    const f = fixture(
      t,
      'LEASE_WIDEN: scripts/lib/b.mts\n- **LEASE_WIDEN: src/server/kernel/k.ts**\nLEASE_WIDEN: AGENTS.md\n',
    )
    const r = await retryLeaseWiden([f.row], f.opts, f.deps)
    assert.equal(f.reruns.length, 0)
    assert.equal(r.changed, true)
    assert.equal(
      r.rows[0]!.detail,
      'blocked-lease: lease-widen-needed=scripts/lib/b.mts,src/server/kernel/k.ts,AGENTS.md',
    )
    assert.deepEqual(f.lines, [
      '[kovo-dispatch] LEASE_WIDEN_HARD_FENCE job=feat-a outcome=lease-widen-needed ' +
        'fenced=src/server/kernel/k.ts,AGENTS.md requested=scripts/lib/b.mts,src/server/kernel/k.ts,AGENTS.md action=re-lease',
    ])
  })

  it('leaves fix-p0 streams to their supervisor, rows without a request silent, and refusals logged', async t => {
    const p0 = fixture(t, 'LEASE_WIDEN: scripts/lib/b.mts\n', 'fix-p0-pmr-0123456789ab')
    await retryLeaseWiden([p0.row], p0.opts, p0.deps)
    assert.equal(p0.reruns.length, 0)
    assert.match(
      p0.lines[0]!,
      /^\[kovo-dispatch\] LEASE_WIDEN_SKIPPED job=fix-p0-pmr-0123456789ab reason=p0-supervisor/,
    )

    const none = fixture(t, 'Done nothing.\n')
    const quiet = await retryLeaseWiden(
      [none.row, { ...none.row, detail: null, exit: 0 }],
      none.opts,
      none.deps,
    )
    assert.deepEqual([quiet.changed, none.lines, none.reruns.length], [false, [], 0])

    const leased = fixture(t, 'LEASE_WIDEN: scripts/lib/a.mts\n')
    const kept = await retryLeaseWiden([leased.row], leased.opts, leased.deps)
    assert.deepEqual([kept.changed, leased.reruns.length], [false, 0])
    assert.match(
      leased.lines[0]!,
      /^\[kovo-dispatch\] LEASE_WIDEN_REFUSED job=feat-a .*rejected=scripts\/lib\/a\.mts:already-leased/,
    )
  })
})
