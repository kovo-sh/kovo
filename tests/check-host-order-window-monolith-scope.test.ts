/**
 * c79 Move #7 / QA-D3B9C4FCF: `scripts/check-host-order-window.ts` scans EVERY kernel-manifest `.ts` file (not only
 * `src/server/kernel/**` plus `composite-receipt.ts`) for every order field, and host span bounds (`startedAt` /
 * `endedAt`) plus the receive stamp (`receivedAtMs`) are raw host clock reads. Every case runs the guard's `main` in
 * process (`runCliInProcess`; spawn parity lives in `run-cli-in-process-parity.test.ts`) against a fixture root
 * carrying its own kernel manifest.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-host-order-window.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MONOLITH = 'src/server/fixture-verdict-monolith.ts'
const OUTSIDE = 'src/server/fixture-not-kernel.ts'

interface Report {
  readonly ok: boolean
  readonly counts: Record<string, number>
  readonly sites: readonly {
    readonly file: string
    readonly line: number
    readonly detail: string
  }[]
}

async function scan(
  source: string,
  pins: Record<string, number>,
): Promise<{ status: number; report: Report; stderr: string }> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-host-order-monolith-'))
  const files: Record<string, string> = {
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [MONOLITH] }),
    'scripts/host-order-window-baseline.json': `${JSON.stringify({ version: 1, description: 'fixture', sites: pins })}\n`,
    [MONOLITH]: source,
    // Not in the manifest and outside src/server/kernel: never scanned.
    [OUTSIDE]: 'export const z = (a: { seq: number }, b: { seq: number }) => a.seq < b.seq\n',
  }
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const r = await runCliInProcess(main, ['--root', root, '--json'])
    return { status: r.status, report: JSON.parse(r.stdout) as Report, stderr: r.stderr }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const TYPE =
  'type E = { startedAt: number; endedAt: number; receivedAtMs: number; factLogSeq: number }'

describe('check-host-order-window: every kernel-manifest monolith, host clock span fields (in-process main)', () => {
  for (const [name, expr, detail] of [
    ['startedAt < endedAt', 'p.startedAt < q.endedAt', /raw timestamp comparison '\.startedAt <'/],
    ['receivedAtMs <=', 'p.receivedAtMs <= q.receivedAtMs', /'\.receivedAtMs <='/],
    [
      'factLogSeq <',
      'p.factLogSeq < q.factLogSeq',
      /raw completion-order comparison '\.factLogSeq <'/,
    ],
    ["['endedAt'] >=", "p['endedAt'] >= q.startedAt", /\['endedAt'\] >=/],
  ] as const)
    it(`an unpinned '${name}' in a manifest monolith fails closed; pinned it passes`, async () => {
      const src = `${TYPE}\nexport const f = (p: E, q: E) => ${expr}\n`
      const fail = await scan(src, {})
      assert.equal(fail.status, 1, fail.stderr)
      assert.equal(fail.report.ok, false)
      assert.deepEqual(fail.report.counts, { [MONOLITH]: 1 })
      assert.equal(fail.report.sites.length, 1)
      assert.equal(fail.report.sites[0]!.line, 2)
      assert.match(fail.report.sites[0]!.detail, detail)
      const pinned = await scan(src, { [MONOLITH]: 1 })
      assert.equal(pinned.status, 0, pinned.stderr)
    })

  it('local aliases and helpers of the new fields count; bare identifiers and equality do not', async () => {
    const src = [
      TYPE,
      'const done = (e: E) => e.endedAt',
      'export const a = (p: E, q: E) => { const s = q.startedAt; return done(p) < s }',
      'export const b = (startedAt: number, endedAt: number) => startedAt < endedAt',
      'export const c = (p: E, q: E) => p.receivedAtMs === q.receivedAtMs',
    ].join('\n')
    const r = await scan(src, {})
    assert.equal(r.status, 1, r.stderr)
    assert.deepEqual(
      r.report.sites.map(s => s.line),
      [3],
    )
  })

  it('a stale pin on the widened scope fails until pruned (shrink-only)', async () => {
    const r = await scan(`${TYPE}\nexport const f = (p: E, q: E) => p.endedAt < q.startedAt\n`, {
      [MONOLITH]: 2,
    })
    assert.equal(r.status, 1)
    assert.ok(r.report.counts[MONOLITH] === 1)
  })

  it('the repo passes with the newly covered monolith sites pinned', async () => {
    const r = await runCliInProcess(main, ['--json'], { cwd: REPO })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as Report
    assert.equal(report.ok, true)
    assert.ok(report.sites.some(s => s.file === 'src/server/host-fact-log.ts'))
    assert.ok(report.sites.some(s => /receivedAtMs/.test(s.detail)))
  })
})
