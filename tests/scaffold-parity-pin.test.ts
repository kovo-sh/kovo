/**
 * R3-05 parity-pin scaffolder (`scripts/scaffold-parity-pin.mts`) + its review-packet hint.
 *   - the real CLI clones a real FP corpus case into a temp out-dir: valid JSON, new id, forced rejecting verdict,
 *     `covers.files` checked against `scripts/kernel-manifest.json`, and the base's `{ id, signature }` pin;
 *   - fail closed (exit 1, nothing written): non-manifest covers, TP / id-routed bases, existing ids;
 *   - `--list-closest` ranks real self-replayable FP pins covering a real kernel oracle file;
 *   - the review packet names the closest pins and the exact scaffolder command.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildKernelReviewPacket,
  corpusPinSummary,
  type CorpusPinSummary,
  rankClosestCorpusPins,
} from '../scripts/lib/kernel-review-packet.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/scaffold-parity-pin.mts')
const PARITY = join(REPO_ROOT, 'tests/parity')
const MANIFEST = new Set(
  (
    JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      files: string[]
    }
  ).files,
)
const COMPOSITE_BASE = 'a2-universal-primitive-cache-control-spoof-neon-fp'
const VARIANT_PIN_BASE = 'r305-c59-prestaged-offer-twin-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/self-role-grant.ts'
const COVERS = ['src/server/verify-claims.ts', 'src/server/composite-receipt.ts']

const readJson = (path: string): Record<string, unknown> =>
  JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>

function tempOut(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-scaffold-pin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const run = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, timeout: 20_000 })

const filesIn = (dir: string): string[] =>
  ['corpus', 'pin-signatures'].flatMap(d =>
    existsSync(join(dir, d)) ? readdirSync(join(dir, d)).map(f => `${d}/${f}`) : [],
  )

describe('scaffold-parity-pin CLI (real process)', () => {
  test('clones a real FP case into a signed rejecting pin with manifest-checked covers', async t => {
    const out = tempOut(t)
    const id = 'r305-scaffold-test-clone-fp'
    const res = await run(t, [
      '--from',
      COMPOSITE_BASE,
      '--id',
      id,
      '--covers',
      COVERS.join(','),
      '--out-dir',
      out,
    ])
    assert.equal(res.status, 0, res.stderr)
    const base = readJson(join(PARITY, 'corpus', `${COMPOSITE_BASE}.json`))
    const clone = readJson(join(out, 'corpus', `${id}.json`))
    assert.equal(clone.id, id)
    assert.equal(clone.side, 'fp')
    assert.equal(clone.source, 'independent_review')
    assert.deepEqual(clone.expected, { ...(base.expected as object), confirmed: false })
    const covers = clone.covers as { files: string[]; classes?: unknown }
    assert.deepEqual(covers.files, [...COVERS].sort())
    for (const f of covers.files) assert.ok(MANIFEST.has(f), `${f} not in kernel manifest`)
    assert.deepEqual(covers.classes, (base.covers as { classes?: unknown }).classes)
    assert.deepEqual(
      clone.exchanges,
      base.exchanges,
      'evidence is cloned verbatim for the reviewer to mutate',
    )
    assert.match(String(clone.description), /^TODO\(R3-05 reviewer\)/)
    const basePin = readJson(join(PARITY, 'pin-signatures', `${COMPOSITE_BASE}.json`))
    assert.deepEqual(readJson(join(out, 'pin-signatures', `${id}.json`)), {
      id,
      signature: basePin.signature,
    })
    assert.ok(
      corpusPinSummary(readFileSync(join(out, 'corpus', `${id}.json`), 'utf8'))?.selfReplayable,
    )
    assert.match(res.stdout, new RegExp(`signature ${String(basePin.signature)}`))
  })

  test('drops base-owned *Pins variant arrays from the clone', async t => {
    const out = tempOut(t)
    const id = 'r305-scaffold-test-variant-fp'
    const res = await run(t, [
      '--from',
      VARIANT_PIN_BASE,
      '--id',
      id,
      '--covers',
      ORACLE_FILE,
      '--out-dir',
      out,
    ])
    assert.equal(res.status, 0, res.stderr)
    const baseKeys = Object.keys(readJson(join(PARITY, 'corpus', `${VARIANT_PIN_BASE}.json`)))
    const dropped = baseKeys.filter(k => k.endsWith('Pins'))
    assert.ok(dropped.length > 0, 'fixture base must carry a *Pins array')
    const clone = readJson(join(out, 'corpus', `${id}.json`))
    for (const k of dropped) assert.equal(k in clone, false, `${k} survived the clone`)
    assert.match(res.stdout, /dropped base variant pins/)
  })

  test('--dry-run writes nothing', async t => {
    const out = tempOut(t)
    const res = await run(t, [
      '--from',
      COMPOSITE_BASE,
      '--id',
      'r305-scaffold-dry-fp',
      '--covers',
      COVERS[0]!,
      '--out-dir',
      out,
      '--dry-run',
    ])
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /^would write /)
    assert.deepEqual(filesIn(out), [])
  })

  test('a non-manifest --covers file fails closed without writing', async t => {
    const out = tempOut(t)
    const res = await run(t, [
      '--from',
      COMPOSITE_BASE,
      '--id',
      'r305-scaffold-bad-fp',
      '--covers',
      `${COVERS[0]},src/server/app.ts`,
      '--out-dir',
      out,
    ])
    assert.equal(res.status, 1)
    assert.match(res.stderr, /not in scripts\/kernel-manifest\.json.*src\/server\/app\.ts/)
    assert.deepEqual(filesIn(out), [])
  })

  test('TP and id-routed bases, id-routed new ids and existing ids fail closed', async t => {
    const out = tempOut(t)
    const corpus = readdirSync(join(PARITY, 'corpus')).map(f => readJson(join(PARITY, 'corpus', f)))
    const tp = corpus.find(c => c.side === 'tp')
    const routed = corpus.find(
      c => c.side === 'fp' && String(c.id).startsWith('v10-tenancy-canary-'),
    )
    assert.ok(tp && routed)
    for (const [from, id, why] of [
      [String(tp.id), 'r305-scaffold-tp-fp', /must be an FP case/],
      [String(routed.id), 'r305-scaffold-routed-fp', /must replay from its own JSON/],
      [COMPOSITE_BASE, 'v10-tenancy-canary-scaffold-fp', /id-routed case families/],
    ] as const) {
      const res = await run(t, [
        '--from',
        from,
        '--id',
        id,
        '--covers',
        COVERS[0]!,
        '--out-dir',
        out,
      ])
      assert.equal(res.status, 1, `${from} -> ${id}`)
      assert.match(res.stderr, why)
    }
    assert.deepEqual(filesIn(out), [])
    const id = 'r305-scaffold-taken-fp'
    const args = ['--from', COMPOSITE_BASE, '--id', id, '--covers', COVERS[0]!, '--out-dir', out]
    assert.equal((await run(t, args)).status, 0)
    writeFileSync(join(out, 'corpus', `${id}.json`), '{"keep":true}\n')
    const again = await run(t, args)
    assert.equal(again.status, 1)
    assert.match(again.stderr, /refusing to overwrite/)
    assert.equal(readFileSync(join(out, 'corpus', `${id}.json`), 'utf8'), '{"keep":true}\n')
  })

  test('--list-closest prints the closest real FP pins covering a kernel oracle file', async t => {
    const res = await run(t, ['--list-closest', ORACLE_FILE])
    assert.equal(res.status, 0, res.stderr)
    const ids = res.stdout
      .trim()
      .split('\n')
      .map(l => l.split('\t')[0]!)
    assert.ok(ids.length >= 1 && ids.length <= 3, res.stdout)
    for (const id of ids) {
      const summary = corpusPinSummary(readFileSync(join(PARITY, 'corpus', `${id}.json`), 'utf8'))
      assert.ok(summary?.selfReplayable && summary.side === 'fp', id)
      assert.ok(summary.coversFiles.includes(ORACLE_FILE), id)
      assert.ok(
        existsSync(join(PARITY, 'pin-signatures', `${id}.json`)),
        `${id} has no pin signature`,
      )
    }
    const bad = await run(t, ['--list-closest', 'README.md'])
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /kernel-manifest/)
  })
})

describe('closest-pin ranking', () => {
  const pin = (
    id: string,
    coversFiles: string[],
    side = 'fp',
    selfReplayable = true,
  ): CorpusPinSummary => ({
    id,
    side,
    coversFiles,
    selfReplayable,
  })

  test('ranks by matched files, then tightest covers, then id; skips TP and non-self-replayable', () => {
    const ranked = rankClosestCorpusPins(
      [
        pin('wide-one', ['a', 'x', 'y']),
        pin('b-tight', ['a']),
        pin('a-tight', ['a']),
        pin('both', ['a', 'b', 'z']),
        pin('tp-both', ['a', 'b'], 'tp'),
        pin('routed-both', ['a', 'b'], 'fp', false),
        pin('unrelated', ['q']),
      ],
      ['a', 'b'],
    )
    assert.deepEqual(
      ranked.map(p => p.id),
      ['both', 'a-tight', 'b-tight'],
    )
  })

  test('id-routed families are never self-replayable', () => {
    const text = (id: string) =>
      JSON.stringify({ id, side: 'fp', covers: { files: ['a'] }, paths: { composite: true } })
    assert.equal(corpusPinSummary(text('plain-fp'))?.selfReplayable, true)
    assert.equal(corpusPinSummary(text('v10-intra-tenant-rbac-x-fp'))?.selfReplayable, false)
    const noReceipt = JSON.stringify({
      id: 'p-fp',
      side: 'fp',
      covers: { files: ['a'] },
      paths: { proofReceipt: true },
    })
    assert.equal(corpusPinSummary(noReceipt)?.selfReplayable, false)
  })
})

test('review packet names the closest FP pins and the exact scaffolder command', () => {
  const files = ['src/server/composite-receipt.ts', ORACLE_FILE]
  const packet = buildKernelReviewPacket({
    cwd: REPO_ROOT,
    baseRef: 'HEAD',
    headRef: 'HEAD',
    kernelFiles: files,
  })
  assert.equal(packet.kind, 'packet', packet.kind === 'unavailable' ? packet.reason : '')
  const summaries = readdirSync(join(PARITY, 'corpus')).flatMap(
    f => corpusPinSummary(readFileSync(join(PARITY, 'corpus', f), 'utf8')) ?? [],
  )
  const closest = rankClosestCorpusPins(summaries, files)
  assert.ok(closest.length > 0)
  assert.ok(
    packet.markdown.includes(
      `\`node scripts/scaffold-parity-pin.mts --from ${closest[0]!.id} --id <new-r305-case-id> --covers ${files.join(',')}\``,
    ),
    packet.markdown,
  )
  for (const p of closest) assert.ok(packet.markdown.includes(`- \`${p.id}\``), p.id)
  assert.match(packet.markdown, /### Scaffold your rejecting FP corpus pin\n/)
})
