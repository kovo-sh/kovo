/**
 * Conserved-mass live-shim splits (`scripts/path-moves.json` `liveShimUntil`): a 1-to-many pure split of a flat
 * `src/server/<monolith>.ts` into `src/server/kernel/**` keeps its `from` on disk as a pure re-export shim until the
 * milestone retires it. The ledger pools the `from` budget across `[from, ...to]` (path-aliases conserved mass and
 * the bl-heuristic ratchet's cross-subdir accounting), while +1 net heuristic, unmoved growth, or non-re-export logic
 * in the shim still fails closed. CLIs run as real processes against hermetic temp fixtures (no git remote, no network).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAliasedCountBaseline,
  liveShimSplits,
  parseMoveLedger,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { spawnDisposable } from './helpers/disposable.ts'

type TT = Pick<TestContext, 'after'>

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RATCHET = join(ROOT, 'scripts', 'check-bl-heuristic-ratchet.mts')
const ALIASES = join(ROOT, 'scripts', 'lib', 'path-aliases.ts')
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const FROM = 'src/server/mono.ts'
const TO_A = 'src/server/kernel/mono-a.ts'
const TO_B = 'src/server/kernel/mono-b.ts'
const PART_A = ['export const A_RE = /a+/', 'export const B_RE = /b+/'].join('\n')
const PART_B = [
  "export const WORDS = new Set(['x', 'y'])",
  "export const strip = (s: string) => s.replace(/z/g, '')",
].join('\n')
const SHIM = "export * from './kernel/mono-a.ts'\nexport * from './kernel/mono-b.ts'\n"

const split = (to: string, extra: Record<string, unknown> = {}) => ({
  from: FROM,
  to,
  wave: 'W5',
  shimExpiresWave: 'W5',
  kind: 'split',
  liveShimUntil: 'c63-w1z',
  ...extra,
})
const LIVE_LEDGER = { version: 1, moves: [split(TO_A), split(TO_B)] }

function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}

/** Async real-process run, torn down with the test so independent CLI spawns overlap. */
async function run(
  t: TT,
  cwd: string,
  script: string,
  args: string[],
  env: NodeJS.ProcessEnv = ENV,
) {
  const { child } = spawnDisposable(t, process.execPath, [script, ...args], {
    ...{ cwd, env, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}

/** Pre-split tree: flat monolith + an unrelated kernel file, with the shrink-only baseline written over it. */
async function preSplitFixture(t: TT): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'live-shim-'))
  dirs.push(dir)
  write(dir, FROM, `${PART_A}\n${PART_B}\n`)
  write(dir, 'src/server/kernel/other.ts', 'export const K_RE = /k/\n')
  const init = await run(t, dir, RATCHET, ['--write-baseline'])
  assert.equal(init.status, 0, init.stderr)
  return dir
}

/** Apply the verbatim split (shim + two kernel leaves), optionally recording the live-shim ledger. */
function applySplit(dir: string, o: { ledger: boolean; shim?: string; partA?: string }): void {
  write(dir, FROM, o.shim ?? SHIM)
  write(dir, TO_A, `${o.partA ?? PART_A}\n`)
  write(dir, TO_B, `${PART_B}\n`)
  if (o.ledger) write(dir, 'scripts/path-moves.json', JSON.stringify(LIVE_LEDGER))
}

describe('path-move ledger: liveShimUntil schema + validation', () => {
  it('parses 1-to-many live-shim splits and rejects malformed / inconsistent / non-split entries', () => {
    const ledger = parseMoveLedger(LIVE_LEDGER)
    assert.deepEqual([...liveShimSplits(ledger)], [[FROM, [TO_A, TO_B]]])
    assert.equal(
      liveShimSplits(
        parseMoveLedger({ version: 1, moves: [{ ...split(TO_A), liveShimUntil: undefined }] }),
      ).size,
      0,
    )
    const bad: Array<[unknown[], RegExp]> = [
      [[split(TO_A, { kind: 'move' })], /'liveShimUntil' must be .* on a 'split' entry/],
      [[split(TO_A, { liveShimUntil: '' })], /'liveShimUntil' must be/],
      [[split(TO_A, { liveShimUntil: 'W1-Z' })], /'liveShimUntil' must be/],
      [[split(TO_A, { liveShimUntil: 7 })], /'liveShimUntil' must be/],
      [[split(TO_A), split(TO_B, { liveShimUntil: 'c63-w2z' })], /must share one 'liveShimUntil'/],
      [[split(TO_A), split(TO_B, { liveShimUntil: undefined })], /must share one 'liveShimUntil'/],
      [[split(TO_A, { liveShimUntil: undefined }), split(TO_B)], /must share one 'liveShimUntil'/],
    ]
    for (const [moves, re] of bad) assert.throws(() => parseMoveLedger({ version: 1, moves }), re)
  })

  it('pools the `from` budget across [from, ...to]: a pure move conserves mass, +1 net fails', () => {
    const ledger = parseMoveLedger(LIVE_LEDGER)
    const baseline = { [FROM]: 4, 'src/server/kernel/other.ts': 1 }
    assert.deepEqual(
      evaluateAliasedCountBaseline(
        { [TO_A]: 2, [TO_B]: 2, 'src/server/kernel/other.ts': 1 },
        baseline,
        ledger,
      ),
      [],
    )
    const grown = evaluateAliasedCountBaseline({ [TO_A]: 3, [TO_B]: 2 }, baseline, ledger)
    assert.deepEqual(
      grown.map(v => [v.group, v.allowed, v.actual]),
      [[[TO_A, TO_B, FROM], 4, 5]],
    )
  })

  it('accepts a live shim only while `from` is an on-disk pure re-export shim of its targets', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'live-shim-validate-'))
    dirs.push(dir)
    applySplit(dir, { ledger: true })
    const ledger = parseMoveLedger(LIVE_LEDGER)
    assert.deepEqual(validateLedgerEntries(dir, ledger, { currentWave: 'W5' }).errors, [])
    assert.equal(
      (await run(t, ROOT, ALIASES, ['--validate', '--current-wave', 'W5', '--root', dir])).status,
      0,
    )

    write(dir, FROM, `${SHIM}export const extra = (s: string) => s.trim()\n`)
    const logic = await run(t, ROOT, ALIASES, ['--validate', '--current-wave', 'W5', '--root', dir])
    assert.equal(logic.status, 1)
    assert.match(
      logic.stderr,
      /source 'src\/server\/mono\.ts' still exists but is not a pure re-export shim/,
    )

    write(dir, FROM, "export * from './kernel/other.ts'\n")
    write(dir, 'src/server/kernel/other.ts', 'export const K = 1\n')
    assert.match(
      validateLedgerEntries(dir, ledger).errors.join('\n'),
      /does not re-export from its ledger target/,
    )

    rmSync(join(dir, FROM))
    assert.match(
      validateLedgerEntries(dir, ledger).errors.join('\n'),
      /live shim 'src\/server\/mono\.ts' .* is missing/,
    )
  })
})

describe('bl-heuristic ratchet: cross-subdir live-shim pooling', { concurrency: true }, () => {
  it('a verbatim flat -> kernel split passes only with the live-shim ledger; any net growth fails closed', async t => {
    const [pure, noLedger, plusOne, unmoved, logicShim] = await Promise.all(
      [0, 1, 2, 3, 4].map(() => preSplitFixture(t)),
    )
    applySplit(pure!, { ledger: true })
    applySplit(noLedger!, { ledger: false })
    applySplit(plusOne!, { ledger: true, partA: `${PART_A}\nexport const C_RE = /c+/` })
    applySplit(unmoved!, { ledger: true })
    write(
      unmoved!,
      'src/server/kernel/other.ts',
      'export const K_RE = /k/\nexport const K2_RE = /k2/\n',
    )
    applySplit(logicShim!, { ledger: true, shim: `${SHIM}export const extra = 1\n` })
    const [r0, r1, r2, r3, r4] = await Promise.all(
      [pure, noLedger, plusOne, unmoved, logicShim].map(d => run(t, d!, RATCHET, [])),
    )

    assert.equal(r0!.status, 0, r0!.stderr)
    assert.match(r0!.stdout, /^PASS bl-heuristic ratchet: regexHits 4\/4, wordlistSets 1\/1/)
    assert.match(r0!.stdout, /NOTE passes only via live-shim pooling/)

    assert.equal(r1!.status, 1, 'without the ledger the kernel subdir grows')
    assert.match(r1!.stderr, /src\/server\/kernel\/: regexHits 1 -> 4 \(\+3\)/)

    assert.equal(r2!.status, 1, '+1 net regex inside the pooled group fails')
    assert.match(r2!.stderr, /src\/server\/<live-shim:mono\.ts>\/: regexHits 3 -> 4 \(\+1\)/)
    assert.match(
      r2!.stderr,
      /^ {2}src\/server\/<live-shim:mono\.ts>\/kernel\/mono-a\.ts: regexHits \+3/m,
    )

    assert.equal(r3!.status, 1, 'growth in an unmoved kernel file is never credited')
    assert.match(r3!.stderr, /src\/server\/kernel\/: regexHits 1 -> 2 \(\+1\)/)
    assert.match(r3!.stderr, /^ {2}src\/server\/kernel\/other\.ts: regexHits \+1/m)

    assert.equal(r4!.status, 1, 'a shim carrying logic is refused pooling')
    assert.match(r4!.stderr, /NOTE live-shim pooling refused[\s\S]*not a pure re-export shim/)
    assert.match(r4!.stderr, /src\/server\/kernel\/: regexHits 1 -> 4 \(\+3\)/)
  })

  it('the base-ref ratchet pools too: a rewritten post-split baseline is not a raised allowance', async t => {
    const dir = await preSplitFixture(t)
    const cfg = [
      'user.name=t',
      'user.email=t@t',
      'commit.gpgsign=false',
      'core.hooksPath=/dev/null',
    ].flatMap(c => ['-c', c])
    const git = (...args: string[]) =>
      execFileSync('git', [...cfg, ...args], { cwd: dir, stdio: 'pipe' })
    git('init', '-q')
    git('add', '-A')
    git('commit', '-qm', 'base')
    git('tag', 'base')
    applySplit(dir, { ledger: true })
    const rewrite = await run(t, dir, RATCHET, ['--write-baseline'])
    assert.equal(rewrite.status, 0, rewrite.stderr)
    const written = JSON.parse(
      readFileSync(join(dir, 'scripts/bl-heuristic-baseline.json'), 'utf8'),
    )
    assert.deepEqual(
      written.subdirs.kernel,
      { regexHits: 4, wordlistSets: 1 },
      'the written baseline stays the raw scan',
    )
    git('add', '-A')
    git('commit', '-qm', 'split')
    const withBase = { ...ENV, KOVO_GATE_BASE_REF: 'base' }
    const pooled = await run(t, dir, RATCHET, [], withBase)
    assert.equal(pooled.status, 0, pooled.stderr)
    assert.doesNotMatch(pooled.stdout, /passes only via live-shim pooling/)

    rmSync(join(dir, 'scripts/path-moves.json'))
    const unpooled = await run(t, dir, RATCHET, [], withBase)
    assert.equal(unpooled.status, 1)
    assert.match(unpooled.stderr, /baseline raised above base: regexHits kernel 1 -> 4/)
  })
})
