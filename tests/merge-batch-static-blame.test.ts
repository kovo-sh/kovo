/**
 * scripts/merge-batch.mjs: a red batch gate that failed only in typecheck / static-check phases ejects exactly the
 * owners of the `path(line,col)` / `path:line` findings its log names (scripts/lib/merge-batch-static-findings.mts):
 * a file one member touches goes to that member, a file 2+ members touch goes to the member whose own hunk covers
 * the cited line, and anything else (unmapped file, unowned line, unparsable section) keeps today's solo fan-out.
 * Hermetic: real temp git repos, injected gate (its log carries the worker-gate step sections), no network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { GitRunner, OwnedBranch } from '../scripts/lib/merge-batch-blame.mts'
import { gateFindings, redGateOwnership } from '../scripts/lib/merge-batch-static-findings.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GIT_ENV: Record<string, string | undefined> = {
  ...process.env,
  GIT_AUTHOR_NAME: 'sb-test',
  GIT_AUTHOR_EMAIL: 'sb@test.local',
  GIT_COMMITTER_NAME: 'sb-test',
  GIT_COMMITTER_EMAIL: 'sb@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const GROWTH = 'function growth & file size baseline ratchet'

/** A worker-gate log: one `== <step>` section per entry, then the FAILED_PHASES line. */
const gateLog = (phases: string, sections: Record<string, string>) =>
  [
    '',
    ...Object.entries(sections).flatMap(([step, body]) => [`== ${step}`, body, '']),
    '== phase summary',
    `worker-gate: FAILED_PHASES=${phases}`,
    '',
  ].join('\n')
const diag = (file: string, line = 2) =>
  `${file}(${line},7): error TS2554: Expected 2 arguments, but got 1.`

describe('gateFindings', () => {
  test('typecheck-only: tsc positions from the full typecheck section; garbled tsc is unparsable', () => {
    const only = gateFindings(gateLog('typecheck', { typecheck: diag('src/b.ts', 4) }))
    assert.deepEqual(only, {
      kind: 'findings',
      phases: ['typecheck'],
      findings: [{ file: 'src/b.ts', line: 4, phase: 'typecheck' }],
    })
    assert.equal(
      gateFindings(gateLog('typecheck', { typecheck: 'garbled error TS1 line' })).kind,
      'unparsable',
    )
    assert.equal(gateFindings('no phases at all\n').kind, 'other')
  })

  test('static checks: path:line and path(line,col) positions, merged with typecheck, deduplicated', () => {
    const log = gateLog(`typecheck; static: ${GROWTH}`, {
      typecheck: diag('src/a.ts'),
      [GROWTH]: [
        'FAIL src/s.ts:12 [growth] fn grew by 9 lines',
        '  ./scripts/x.mts(3,1) over baseline; see src/a.ts:2',
        'FAILED: function growth (exit 1)',
      ].join('\n'),
    })
    const f = gateFindings(log)
    assert.equal(f.kind, 'findings')
    if (f.kind !== 'findings') return
    assert.deepEqual(f.phases, ['typecheck', `static: ${GROWTH}`])
    assert.deepEqual(
      f.findings.map(x => `${x.phase}|${x.file}:${x.line}`),
      [
        'typecheck|src/a.ts:2',
        `static: ${GROWTH}|src/s.ts:12`,
        `static: ${GROWTH}|scripts/x.mts:3`,
      ],
    )
  })

  test('fail closed: no position, a path outside the repo, a missing section; other phases are not ours', () => {
    const s = (body: string) => gateFindings(gateLog(`static: ${GROWTH}`, { [GROWTH]: body }))
    assert.deepEqual(s('baseline exceeded: 5 > 4'), {
      kind: 'unparsable',
      reason: `static: ${GROWTH}: no file:line position`,
    })
    assert.equal(s('FAIL /abs/x.ts:3 bad').kind, 'unparsable')
    assert.equal(s('FAIL ../up.ts:3 bad').kind, 'unparsable')
    assert.deepEqual(gateFindings(gateLog(`static: ${GROWTH}`, { other: 'src/a.ts:1' })), {
      kind: 'unparsable',
      reason: `gate log has no ${GROWTH} section`,
    })
    const mixed = gateLog(`static: ${GROWTH};fast behavioral suites`, { [GROWTH]: 'src/a.ts:1' })
    assert.equal(gateFindings(mixed).kind, 'other')
    const infra = `${gateLog(`static: ${GROWTH}`, { [GROWTH]: 'src/a.ts:1' })}  INFRA      -s  static: ${GROWTH}\n`
    assert.equal(gateFindings(infra).kind, 'other')
  })
})

function gitIn(repo: string) {
  return (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

const SHARED = Array.from({ length: 12 }, (_, i) => `export const v${i + 1} = ${i + 1}`)
/** `src/shared.ts` with line `n` (1-based) rewritten by branch `b`. */
const sharedWith = (edits: Record<number, string>) =>
  `${SHARED.map((l, i) => (edits[i + 1] ? `${l} // ${edits[i + 1]}` : l)).join('\n')}\n`

/** Base + b1 (shared.ts line 2) + b2 (shared.ts line 9) + b3 (its own file). */
function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-sb-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-sb-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = gitIn(repo)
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
  const base = commit({ 'src/shared.ts': sharedWith({}) }, 'base')
  const branches: Record<string, Record<string, string>> = {
    b1: { 'src/shared.ts': sharedWith({ 2: 'b1' }) },
    b2: { 'src/shared.ts': sharedWith({ 9: 'b2' }) },
    b3: { 'src/b3.ts': 'export const b3 = 1\n' },
  }
  const group: OwnedBranch[] = []
  for (const [b, files] of Object.entries(branches)) {
    git('checkout', '-q', '-b', b, 'main')
    group.push({ name: b, sha: commit(files, b) })
  }
  git('checkout', '-q', '-b', 'tip', 'main')
  git('merge', '-q', '--no-edit', 'b1', 'b2', 'b3')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { repo, stateDir, git, base, tip, group }
}

const runner: GitRunner = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
  return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
}
const noReach = { reach: () => ({ kind: 'closure' as const, tests: new Set<string>() }) }

describe('redGateOwnership: line evidence picks the owner of a file 2+ members touch', () => {
  test('the cited line is in b2s own hunk: only b2 ejected; an unchanged line keeps the split', t => {
    const { repo, base, tip, group } = setup(t)
    const own = (body: string) =>
      redGateOwnership(
        runner,
        repo,
        {
          baseSha: base,
          tip,
          group,
          gateLog: gateLog(`static: ${GROWTH}`, { [GROWTH]: body }),
          baseRed: [],
        },
        noReach,
      )
    const hit = own('FAIL src/shared.ts:9 [growth] fn grew')
    assert.deepEqual(hit.own, {
      kind: 'eject',
      owners: [{ member: group[1], tests: ['src/shared.ts'], exclusive: ['src/shared.ts'] }],
      tests: ['src/shared.ts'],
    })
    assert.deepEqual(hit.lines, [
      `STATIC_EJECT batch=3 branches=b2 phases=static: ${GROWTH} findings=src/shared.ts:9`,
    ])
    const miss = own('FAIL src/shared.ts:5 [growth] fn grew')
    assert.equal(miss.own.kind, 'ambiguous')
    assert.equal(
      miss.lines[0],
      'STATIC_KEPT batch=3 reason=src/shared.ts:5 touched by b1,b2; line evidence names none',
    )
    const both = own('FAIL src/shared.ts:2 a\nFAIL src/shared.ts:9 b\nFAIL src/b3.ts:1 c')
    assert.equal(both.own.kind, 'ambiguous', 'every member owns a finding: nothing left to re-gate')
  })
})

describe('merge-batch: a static-check-only red batch ejects the cited lines owner', () => {
  test('b2 owns src/shared.ts:9 (also touched by b1): b2 ejected, b1 + b3 re-gated once and landed', async t => {
    const { repo, stateDir } = setup(t)
    const gated: string[][] = []
    const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
      gated.push(branches)
      const shared = runner(repo, ['show', `${tipSha}:src/shared.ts`]).out
      if (!shared.includes('// b2')) return { ok: true }
      const logPath = join(stateDir, `gate-${gated.length}.log`)
      const body = 'FAIL src/shared.ts:9 [growth] v9 grew past its baseline'
      writeFileSync(logPath, gateLog(`static: ${GROWTH}`, { [GROWTH]: body, typecheck: 'PASS' }))
      return { ok: false, logPath }
    }
    const err: string[] = []
    const write = process.stderr.write
    process.stderr.write = ((c: string | Uint8Array) => (err.push(String(c)), true)) as typeof write
    let s
    try {
      s = await mb.runMergeBatch(
        {
          repo,
          branches: ['b1', 'b2', 'b3'],
          base: 'main',
          remoteGate: 'off',
          stateDir,
          opusReview: false,
        },
        {
          gate,
          kernelReview: () => ({ ok: true }),
          skipSync: true,
          rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
          rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
        },
      )
    } finally {
      process.stderr.write = write
    }
    const stderr = err.join('')
    assert.deepEqual(gated, [
      ['b1', 'b2', 'b3'],
      ['b1', 'b3'],
    ])
    assert.deepEqual(s.merged, ['b1', 'b3'])
    const b2 = s.results.find((r: { branch: string }) => r.branch === 'b2')
    assert.equal(b2.status, 'GATE_FAILED')
    assert.match(
      String(b2.note),
      new RegExp(`^ejected: static: ${GROWTH} errors in src/shared\\.ts merged with `),
    )
    assert.match(stderr, /^STATIC_EJECT batch=3 branches=b2 /m)
    assert.doesNotMatch(stderr, /SOLO_FANOUT/)
  })
})
