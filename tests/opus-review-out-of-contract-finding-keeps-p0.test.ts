/**
 * Proof (P1 candidate 12): one reviewer finding outside the P0/P1 + seam-rule contract (a stray `P2`, an unknown
 * ruleId) must not erase a valid P0 in the same reviewer payload. Today `parseReviewerStdout` throws for the whole
 * payload, opus-diff-review `reviewShard` turns that into `malformed reviewer output`, and a single-shard review
 * degrades to DEGRADED_ASYNC with exit 0, so a confirmed P0 never blocks. `claude` is a PATH shim (real process).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseReviewerStdout } from '../scripts/lib/opus-review-verdict.mts'

const SCRIPT = resolve('scripts/opus-diff-review.mjs')
const P0 = {
  severity: 'P0',
  ruleId: 'R2',
  file: 'scripts/a.mjs',
  line: 1,
  proof: 'wordlist authz classifier',
}
const payload = (stray: Record<string, unknown>) =>
  JSON.stringify({
    verdict: 'BLOCK',
    findings: [P0, { ...stray, file: 'scripts/a.mjs', line: 1, proof: 'nit' }],
  })

test('a stray P2 finding beside a valid P0 keeps the P0 (parser level)', () => {
  const parsed = parseReviewerStdout(payload({ severity: 'P2', ruleId: 'R5' }), {
    cwd: process.cwd(),
    expectedModel: 'claude-opus-5-5',
  })
  assert.equal(parsed.reviewerVerdict, 'BLOCK')
  assert.ok(parsed.findings.some(f => f.severity === 'P0' && f.ruleId === 'R2'))
})

test('an unknown ruleId beside a valid P0 keeps the P0 (parser level)', () => {
  const parsed = parseReviewerStdout(payload({ severity: 'P1', ruleId: 'R99' }), {
    cwd: process.cwd(),
    expectedModel: 'claude-opus-5-5',
  })
  assert.ok(parsed.findings.some(f => f.severity === 'P0' && f.ruleId === 'R2'))
})

test('single-shard CLI review with a P0 plus a stray P2 BLOCKs (exit 1), never DEGRADED_ASYNC', t => {
  const dir = mkdtempSync(join(tmpdir(), 'odr-stray-sev-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const frame = JSON.stringify({
    type: 'result',
    subtype: 'success',
    is_error: false,
    result: payload({ severity: 'P2', ruleId: 'R5' }),
  })
  writeFileSync(join(dir, 'frame.json'), `${frame}\n`)
  writeFileSync(
    join(bin, 'claude'),
    `#!/bin/sh\ncat >/dev/null\ncat '${join(dir, 'frame.json')}'\n`,
  )
  chmodSync(join(bin, 'claude'), 0o755)
  const r = join(dir, 'repo')
  mkdirSync(join(r, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd: r,
      encoding: 'utf8',
    }).stdout.trim()
  git('init', '-q')
  writeFileSync(join(r, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(r, 'scripts', 'a.mjs'), 'export const a = 1\n')
  git('add', '.')
  git('commit', '-qm', 'head')
  const head = git('rev-parse', 'HEAD')
  const host = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith('ANTHROPIC_')),
  )
  const run = spawnSync(
    process.execPath,
    [
      SCRIPT,
      '--base',
      base,
      '--head',
      head,
      '--cwd',
      r,
      '--json',
      '--local',
      '--queue-file',
      join(dir, 'q.json'),
    ],
    {
      cwd: r,
      encoding: 'utf8',
      env: {
        ...host,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_GATE_STATE_DIR: join(dir, 'state'),
        KOVO_OPUS_REVIEW_CMD: '',
        KOVO_OPUS_REVIEW_LOCAL: '',
        KOVO_OPUS_REVIEW_CACHE_DIR: join(dir, 'cache'),
      },
    },
  )
  const out = JSON.parse(run.stdout.trim().split('\n').pop() || '{}')
  assert.notEqual(out.verdict, 'DEGRADED_ASYNC', `P0 dropped: ${out.reason}`)
  assert.equal(out.verdict, 'BLOCK')
  assert.equal(run.status, 1, run.stderr)
})
