/**
 * SEAM-ADT-AUDIT: the port/seam optionality ratchet, spawned as a real process against the repo and against
 * temp fixture roots (new optional callable / control fails closed; required or ADT-modelled seams pass).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-port-optionality.mts')
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

const run = (args: string[]) =>
  spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 20_000,
  })

/** Fixture root with `src/server/<rel>` files and an (optionally) empty baseline. */
function fixture(files: Record<string, string>, baseline: string[] | null = []): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-port-optionality-'))
  tmps.push(root)
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  if (baseline)
    writeFileSync(
      join(root, 'scripts', 'port-optionality-baseline.json'),
      JSON.stringify({ version: 1, generator: 'test', description: 'test', entries: baseline }),
    )
  return root
}

describe('check-port-optionality.mts (real process)', () => {
  it('passes on the repo with a sorted baseline', () => {
    const r = run(['--json'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.unexpected, [])
    const baseline = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts', 'port-optionality-baseline.json'), 'utf8'),
    )
    assert.deepEqual(baseline.entries, [...new Set(baseline.entries as string[])].sort())
  })

  it('fails closed on a new optional callable or control on a *Port interface', () => {
    const root = fixture({
      'engine/rank.ts': [
        'export interface RankPort {',
        '  setRank?: () => void',
        '  deadlineMs?: number',
        '  label?: string',
        '}',
      ].join('\n'),
    })
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.match(
      r.stderr,
      /src\/server\/engine\/rank\.ts:2 RankPort\.setRank \(optional_callable\)/,
    )
    assert.match(
      r.stderr,
      /src\/server\/engine\/rank\.ts:3 RankPort\.deadlineMs \(optional_control\)/,
    )
    assert.doesNotMatch(r.stderr, /RankPort\.label/)
    assert.match(r.stderr, /discriminated-union ADT/)
    const refused = run(['--root', root, '--write-baseline'])
    assert.equal(refused.status, 1)
    assert.match(refused.stderr, /refused/)
  })

  it('flags optional methods on type-literal aliases under core/ports regardless of name', () => {
    const root = fixture({
      'core/ports/clock.ts': 'export type Clock = { now?(): number } & { signal?: AbortSignal }\n',
    })
    const r = run(['--root', root, '--json'])
    assert.equal(r.status, 1)
    const keys = JSON.parse(r.stdout).unexpected.map((v: { fingerprint: string }) => v.fingerprint)
    assert.deepEqual(keys, [
      'src/server/core/ports/clock.ts:Clock.now',
      'src/server/core/ports/clock.ts:Clock.signal',
    ])
  })

  it('passes when the capability is required or modelled as a discriminated-union ADT', () => {
    const root = fixture({
      'engine/rank.ts': [
        'export interface RankPort {',
        '  setRank: () => void',
        "  deadline: { kind: 'bounded'; deadlineMs: number } | { kind: 'unbounded_test' }",
        '}',
        'interface LocalPort { setRank?: () => void }',
      ].join('\n'),
      'engine/rank.test.ts': 'export interface TestPort { deadlineMs?: number }\n',
    })
    const r = run(['--root', root])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK 0 baselined/)
  })

  it('baselined entries pass, removals shrink via --write-baseline, missing baseline fails closed', () => {
    const files = { 'engine/rank.ts': 'export interface RankPort { setRank?: () => void }\n' }
    const keep = 'src/server/engine/rank.ts:RankPort.setRank'
    const gone = 'src/server/engine/old.ts:OldPort.runId'
    const root = fixture(files, [gone, keep])
    const r = run(['--root', root])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /1 baselined optional seam member\(s\) gone/)
    assert.equal(run(['--root', root, '--write-baseline']).status, 0)
    const shrunk = JSON.parse(
      readFileSync(join(root, 'scripts', 'port-optionality-baseline.json'), 'utf8'),
    )
    assert.deepEqual(shrunk.entries, [keep])

    const bare = fixture(files, null)
    const missing = run(['--root', bare])
    assert.equal(missing.status, 2, 'a deleted baseline is a usage error (exit 2), never a pass')
    assert.match(missing.stderr, /baseline missing/)
    assert.equal(run(['--root', bare, '--write-baseline']).status, 0)
  })

  it('worker-gate registers the ratchet even when the baseline is deleted (fails closed, never skipped)', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-port-optionality-gate-'))
    tmps.push(root)
    mkdirSync(join(root, 'scripts'))
    for (const f of ['worker-gate.sh', 'check-port-optionality.mts'])
      writeFileSync(join(root, 'scripts', f), readFileSync(join(REPO_ROOT, 'scripts', f)))
    const gate = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
      cwd: root,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(gate.status, 0, gate.stderr)
    const line = gate.stdout.split('\n').find(l => l.includes('scripts/check-port-optionality.mts'))
    assert.ok(line, 'check-port-optionality must be registered without a baseline file')
    assert.deepEqual(line.split('\t').slice(1), ['node', 'scripts/check-port-optionality.mts'])
    const missing = run(['--root', root])
    assert.equal(missing.status, 2, missing.stderr)
    assert.match(missing.stderr, /baseline missing/)
  })
})
