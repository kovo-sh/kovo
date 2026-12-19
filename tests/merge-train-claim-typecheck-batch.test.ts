/**
 * GATE-FAIL-SOURCES b, scripts/merge-batch.mjs: a red batch gate that failed ONLY in typecheck ejects the member whose
 * own change covers the erroring line and re-gates the rest ONCE (merge-batch-solo-fanout `runBlameEjection`),
 * instead of gating every member solo; its GATE_FAILED note names the error file, the base sha and the siblings. An
 * error file no member touches keeps today's solo fan-out (scripts/lib/merge-batch-static-findings.mts).
 * Hermetic: real temp git repos, injected gate (its log carries the worker-gate typecheck section), no network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GIT_ENV: Record<string, string | undefined> = {
  ...process.env,
  GIT_AUTHOR_NAME: 'tc-test',
  GIT_AUTHOR_EMAIL: 'tc@test.local',
  GIT_COMMITTER_NAME: 'tc-test',
  GIT_COMMITTER_EMAIL: 'tc@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** A worker-gate log: `== typecheck` section printing `tsc`, then the FAILED_PHASES line. */
const gateLog = (phases: string, tsc: string) =>
  [
    '',
    '== typecheck',
    'typecheck: checkers=2',
    tsc,
    'FAILED: typecheck (tsc --noEmit + check-tsc-budget.ts ceilings)',
    '',
    '== unwired-export / cycle / doc-citation ratchet',
    'PASS: unwired',
    `worker-gate: FAILED_PHASES=${phases}`,
    '',
  ].join('\n')
const diag = (file: string) => `${file}(2,7): error TS2554: Expected 2 arguments, but got 1.`

function gitIn(repo: string) {
  return (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

function commitFiles(repo: string, files: Record<string, string>, msg: string): string {
  const git = gitIn(repo)
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', msg)
  return git('rev-parse', 'HEAD')
}

describe('merge-batch: a typecheck-only red batch ejects the error files owner', () => {
  /** Base + one branch per name (each commits a 2-line `src/<name>.ts`); the gate is red while b2 rides the tip. */
  async function runBatch(t: TestContext, errorFile: string, phases = 'typecheck') {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-tc-batch-'))
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-tc-state-'))
    t.after(() => {
      rmSync(repo, { recursive: true, force: true })
      rmSync(stateDir, { recursive: true, force: true })
    })
    const git = gitIn(repo)
    git('init', '-q', '-b', 'main')
    const base = commitFiles(repo, { 'src/lib.ts': 'export const v = 1\n' }, 'base')
    for (const b of ['b1', 'b2', 'b3']) {
      git('checkout', '-q', '-b', b, 'main')
      commitFiles(
        repo,
        { [`src/${b}.ts`]: `export const ${b} = 1\nexport const ${b}2 = f(1)\n` },
        b,
      )
    }
    git('checkout', '-q', 'main')
    const has = (sha: string, b: string) =>
      spawnSync('git', ['cat-file', '-e', `${sha}:src/${b}.ts`], { cwd: repo, env: GIT_ENV })
        .status === 0
    const gated: string[][] = []
    const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
      gated.push(branches)
      if (!has(tipSha, 'b2')) return { ok: true }
      const logPath = join(stateDir, `gate-${gated.length}.log`)
      writeFileSync(logPath, gateLog(phases, diag(errorFile)))
      return { ok: false, logPath }
    }
    const err: string[] = []
    const write = process.stderr.write
    process.stderr.write = ((c: string | Uint8Array) => (err.push(String(c)), true)) as typeof write
    try {
      const s = await mb.runMergeBatch(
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
      const row = (b: string) => s.results.find((r: { branch: string }) => r.branch === b)
      return { s, row, gated, stderr: err.join(''), base }
    } finally {
      process.stderr.write = write
    }
  }

  test('the error file maps to b2 alone: b2 ejected naming file + base + siblings, rest re-gated once', async t => {
    const { s, row, gated, stderr, base } = await runBatch(t, 'src/b2.ts')
    assert.deepEqual(
      gated,
      [
        ['b1', 'b2', 'b3'],
        ['b1', 'b3'],
      ],
      'batch gate + ONE re-gate of the rest',
    )
    assert.deepEqual(s.merged, ['b1', 'b3'])
    assert.equal(row('b2').status, 'GATE_FAILED')
    const note = String(row('b2').note)
    assert.match(note, /^ejected: typecheck errors in src\/b2\.ts merged with /)
    assert.ok(note.includes(base.slice(0, 12)), `names the base sha: ${note}`)
    assert.match(note, /sibling\(s\) b1@[0-9a-f]{12},b3@[0-9a-f]{12}; rest re-gated green$/)
    assert.match(
      stderr,
      /^STATIC_EJECT batch=3 branches=b2 phases=typecheck findings=src\/b2\.ts:2$/m,
    )
    assert.doesNotMatch(stderr, /SOLO_FANOUT/)
  })

  test('an error file no member touches keeps the solo fan-out', async t => {
    const { s, stderr } = await runBatch(t, 'src/lib.ts')
    assert.match(stderr, /^STATIC_KEPT batch=3 reason=no member touches src\/lib\.ts$/m)
    assert.match(stderr, /^SOLO_FANOUT batch=3 /m)
    assert.deepEqual(s.merged, ['b1', 'b3'])
  })
})
