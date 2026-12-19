/**
 * ADT-SYSTEMATIC-PROGRAM a: the primitive-obsession scanner + shrink-only ratchet, run through its in-process `main`
 * (`runCliInProcess`; spawn parity lives in `run-cli-in-process-parity.test.ts`) against the repo and temp fixture
 * roots, plus the pure scanner and the in-process `main()` contract.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { main, scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE_REL = join('scripts', 'adt-primitive-debt-baseline.json')
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

const run = (args: string[]) => runCliInProcess(main, args, { cwd: REPO_ROOT })

const FIXTURES: Record<string, string> = {
  'boundary/egress/resp.ts':
    'export interface Resp {\n  body: string\n  bodyTruncated?: boolean\n}\n',
  'engine/flags.ts': [
    'export interface Gate {\n  isBlocked?: boolean\n  blockedReason?: string\n}',
    'type Outcome = { ok: boolean; error?: string }',
    '',
  ].join('\n'),
  'verify/hdr.ts':
    'export function mergeHeaders(headers: Record<string, string>): Record<string, string> {\n  return headers\n}\n',
  'kernel/sink.ts':
    'export const checkOrigin = (origin: string, ip?: string): boolean => origin === ip\n',
}

/** Fixture root with `src/server/<rel>` files and an optional baseline. */
function fixture(files: Record<string, string>, baseline: object | null): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-adt-debt-'))
  tmps.push(root)
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, 'src', 'server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, text)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  if (baseline) writeFileSync(join(root, BASELINE_REL), JSON.stringify(baseline))
  return root
}

const FIXTURE_BASELINE = {
  version: 1,
  generator: 'test',
  description: 'test',
  total: 7,
  subdirs: { boundary: 1, engine: 2, kernel: 2, verify: 2 },
}

describe('scanSource (pure)', () => {
  it('detects all four primitive-obsession shapes', () => {
    const kinds = Object.entries(FIXTURES)
      .flatMap(([rel, text]) => scanSource(`src/server/${rel}`, text))
      .map(h => `${h.kind} ${h.symbol}`)
      .sort()
    assert.deepEqual(kinds, [
      'optional-flag-data-pair Gate.isBlocked',
      'optional-flag-data-pair Outcome.ok',
      'raw-header-record mergeHeaders()',
      'raw-header-record mergeHeaders(headers)',
      'raw-string-security-sink checkOrigin(ip)',
      'raw-string-security-sink checkOrigin(origin)',
      'truncated-body-pair Resp.body',
    ])
  })

  it('ignores ADT-shaped, out-of-scope, branded and test-file inputs', () => {
    const clean = [
      [
        'src/server/boundary/a.ts',
        'export type B = { kind: "complete"; body: string } | { kind: "truncated"; body: string }',
      ],
      [
        'src/server/engine/h.ts',
        'export function setHeaders(headers: Record<string, string>): void {}',
      ],
      [
        'src/server/kernel/o.ts',
        'export function f(origin: CanonicalOrigin, ip: ValidatedIpLiteral): void {}',
      ],
      ['src/server/kernel/p.ts', 'function internal(origin: string): void {}'],
      [
        'src/server/kernel/q.ts',
        'export type R = { ok: true; value: string } | { ok: false; error: string }',
      ],
    ]
    for (const [rel, text] of clean)
      assert.deepEqual(scanSource(rel as string, text as string), [], rel)
  })

  it('flags header-named members of exported kernel/verify/boundary interfaces', () => {
    const hits = scanSource(
      'src/server/boundary/x.ts',
      'export interface Req {\n  requestHeaders?: Readonly<Record<string, string>> | undefined\n}\n',
    )
    assert.deepEqual(
      hits.map(h => [h.kind, h.symbol, h.line]),
      [['raw-header-record', 'Req.requestHeaders', 2]],
    )
  })
})

describe('check-adt-primitive-debt.mts (in-process main)', () => {
  it('passes on the repo against the committed baseline', async () => {
    const r = await run(['--json'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.excess, [])
    const baseline = JSON.parse(readFileSync(join(REPO_ROOT, BASELINE_REL), 'utf8'))
    assert.equal(report.current.total <= baseline.total, true)
  })

  it('passes at and below the baseline, fails closed at +1', async () => {
    const at = fixture(FIXTURES, FIXTURE_BASELINE)
    let r = await run(['--root', at])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK 7 hit\(s\) <= baseline 7/)

    const below = fixture(FIXTURES, {
      ...FIXTURE_BASELINE,
      total: 9,
      subdirs: { ...FIXTURE_BASELINE.subdirs, engine: 4 },
    })
    r = await run(['--root', below])
    assert.equal(r.status, 0, r.stderr)

    const plusOne = fixture(
      { ...FIXTURES, 'engine/more.ts': 'interface M { ok: boolean; data?: unknown }\n' },
      FIXTURE_BASELINE,
    )
    r = await run(['--root', plusOne])
    assert.equal(r.status, 1)
    assert.match(r.stderr, /FAIL \[check-adt-primitive-debt\] total: 8 .* > baseline 7/)
    assert.match(r.stderr, /FAIL \[check-adt-primitive-debt\] engine: 3 .* > baseline 2/)
    assert.match(r.stderr, /src\/server\/engine\/more\.ts:1 optional-flag-data-pair M\.ok/)

    // A brand-new subdir is baselined at 0 even when the total has headroom.
    const newDir = fixture(
      { ...FIXTURES, 'storage/s.ts': 'type S = { body: string; truncated: boolean }\n' },
      {
        ...FIXTURE_BASELINE,
        total: 20,
      },
    )
    r = await run(['--root', newDir, '--json'])
    assert.equal(r.status, 1)
    assert.deepEqual(JSON.parse(r.stdout).excess, [{ scope: 'storage', baseline: 0, current: 1 }])
  })

  it('--write-baseline initializes, shrinks, and refuses growth', async () => {
    const root = fixture(FIXTURES, null)
    assert.equal((await run(['--root', root])).status, 2)
    let r = await run(['--root', root, '--write-baseline'])
    assert.equal(r.status, 0, r.stderr)
    const written = JSON.parse(readFileSync(join(root, BASELINE_REL), 'utf8'))
    assert.equal(written.version, 1)
    assert.equal(written.total, 7)
    assert.deepEqual(written.subdirs, FIXTURE_BASELINE.subdirs)

    writeFileSync(
      join(root, 'src/server/kernel/extra.ts'),
      'export function g(ip: string): void {}\n',
    )
    r = await run(['--root', root, '--write-baseline'])
    assert.equal(r.status, 1)
    assert.match(r.stderr, /refused/)
    assert.equal(JSON.parse(readFileSync(join(root, BASELINE_REL), 'utf8')).total, 7)
  })

  it('--rank --json emits a ranked cluster leaderboard', async () => {
    const root = fixture(FIXTURES, null)
    const r = await run(['--root', root, '--rank', '--json'])
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.total, 7)
    assert.equal(out.clusterCount, 4)
    const counts = out.clusters.map((c: { count: number }) => c.count)
    assert.deepEqual(
      counts,
      [...counts].sort((a, b) => b - a),
    )
    const engine = out.clusters.find((c: { cluster: string }) => c.cluster === 'engine')
    assert.deepEqual(engine.byKind, {
      'truncated-body-pair': 0,
      'raw-header-record': 0,
      'optional-flag-data-pair': 2,
      'raw-string-security-sink': 0,
    })
    const limited = JSON.parse(
      (await run(['--root', root, '--rank', '--json', '--limit', '1'])).stdout,
    )
    assert.equal(limited.clusters.length, 1)
    assert.equal((await run(['--root', root, '--rank', '--limit', '0'])).status, 2)
    assert.equal((await run(['--bogus'])).status, 2)
  })
})

describe('exported main() contract', () => {
  it('returns exit codes in-process instead of exiting', () => {
    const at = fixture(FIXTURES, FIXTURE_BASELINE)
    assert.equal(main(['--root', at]), 0)
    const over = fixture(FIXTURES, { ...FIXTURE_BASELINE, total: 6 })
    assert.equal(main(['--root', over]), 1)
    assert.equal(main(['--root', fixture({}, null)]), 2)
    assert.equal(process.exitCode ?? 0, 0)
  })
})
