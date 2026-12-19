/**
 * Parallel-safe live-shim splits: `scripts/path-moves.d/*.json` drop-in ledgers merge into the move ledger (fail closed
 * on cross-file conflicts), and every per-file baseline ratchet pools a validated `liveShimUntil` group
 * (`[from, ...targets]`) as ONE conserved mass. A verbatim split of a flat monolith into sibling modules passes every
 * checker without touching a baseline JSON; +1 net hit, unmoved-file growth, or a shim carrying logic still fails.
 * Each CLI main runs in process against a hermetic temp fixture (no git, no network).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as clones } from '../scripts/check-clones.ts'
import { main as functionGrowth } from '../scripts/check-function-growth.ts'
import { main as losslessBinding } from '../scripts/check-lossless-binding-firewall.ts'
import { main as arbitraryCaps } from '../scripts/check-no-arbitrary-caps.ts'
import { main as semanticRegex } from '../scripts/check-no-semantic-regex.ts'
import { main as statusLiterals } from '../scripts/check-status-literals.ts'
import { main as strictScope } from '../scripts/check-strict-scope.ts'
import { canonicalizeCycle, runUnwiredCheck } from '../scripts/check-unwired.ts'
import {
  comparePooledCounts,
  liveShimGroupFiles,
  loadLiveShimPooling,
  loadMoveLedger,
  loadRepoMoveLedger,
  main as pathAliases,
  parseMoveLedger,
} from '../scripts/lib/path-aliases.ts'
import { runCliInProcess, type CliMain } from './helpers/run-cli-in-process.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const env = { KOVO_GATE_BASE_REF: undefined, KOVO_CURRENT_WAVE: undefined }
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const FROM = 'src/server/mono.ts'
// Targets stay outside kernel/** (arbitrary-caps never scans it, so a moved hit there would just vanish).
const TO_A = 'src/server/mono/part-a.ts'
const TO_B = 'src/server/mono/part-b.ts'
const OTHER = 'src/server/other.ts'
const DROP_IN = 'scripts/path-moves.d/c63-mono.json'
const MANIFEST_SPLIT = [FROM, TO_A, TO_B, OTHER]
const CLONE_BODY = (name: string) =>
  [
    `export function ${name}(xs: number[]): number {`,
    '  let total = 0',
    '  for (const x of xs) {',
    '    if (x > 2) total += x * 3',
    '    else total -= x',
    '  }',
    '  return total + xs.length',
    '}',
  ].join('\n')
/** One hit per ratchet family (status literal, arbitrary slice, semantic regex, lossy read, strict index read). */
const hits = (tag: string) =>
  [
    `export const status${tag} = (r: { status: number }) => r.status === 404`,
    `export const slice${tag} = (items: string[]) => items.slice(0, 5)`,
    `export const ROLE_${tag}_RE = /\\b(?:admin|owner)\\b/i`,
    `export const query${tag} = (u: URL) => u.searchParams.get('id')`,
    `const xs${tag}: number[] = [1, 2, 3]`,
    `export const v${tag}: number = xs${tag}[0]`,
  ].join('\n')
const PART_A = (otherImport: string) =>
  [
    `import { otherFn } from '${otherImport}'`,
    hits('A'),
    CLONE_BODY('cloneOne'),
    'export const useOther = () => otherFn()',
  ].join('\n')
const PART_B = [hits('B'), CLONE_BODY('cloneTwo')].join('\n')
const OTHER_SOURCE =
  "import { statusA } from './mono.ts'\nexport const otherFn = () => statusA({ status: 1 })\n"
const SHIM = "export * from './mono/part-a.ts'\nexport * from './mono/part-b.ts'\n"
const live = (to: string, extra: Record<string, unknown> = {}) => ({
  from: FROM,
  to,
  wave: 'W5',
  shimExpiresWave: 'W5',
  kind: 'split',
  liveShimUntil: 'c63-w1z',
  ...extra,
})
const LIVE_LEDGER = { version: 1, moves: [live(TO_A), live(TO_B)] }

function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}
const manifest = (dir: string, files: readonly string[]) =>
  write(dir, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files }))

async function run(main: CliMain, args: string[]) {
  const { status, stdout, stderr } = await runCliInProcess(main, args, { env })
  return { status, out: stdout + stderr }
}

/** Each checker's real CLI (ratchet mode) against a fixture root. */
const CHECKS: Record<string, (dir: string) => [CliMain, string[]]> = {
  'status-literals': d => [
    statusLiterals,
    ['--root', d, '--baseline', 'scripts/status-literals-baseline.json'],
  ],
  'arbitrary-caps': d => [arbitraryCaps, ['--root', d]],
  'semantic-regex': d => [semanticRegex, ['--root', d]],
  'strict-scope': d => [
    strictScope,
    [
      '--root',
      d,
      '--config',
      'tsconfig.strict.json',
      '--baseline',
      'scripts/strict-scope-baseline.json',
    ],
  ],
  'lossless-binding': d => [losslessBinding, ['--root', d]],
  clones: d => [clones, ['--root', d]],
  'function-growth': d => [
    functionGrowth,
    [
      '--root',
      d,
      '--baseline',
      '--dir',
      'src/server',
      '--max-file-lines',
      '20',
      '--max-fn-lines',
      '6',
    ],
  ],
}

/** Pre-split tree (flat monolith in a cycle with `other.ts`) with every baseline bootstrapped by its real CLI. */
async function preSplitTree(): Promise<string> {
  const dir = tempDir('pool-pre-')
  write(dir, FROM, `${PART_A('./other.ts')}\n${PART_B}\n`)
  write(dir, OTHER, OTHER_SOURCE)
  write(
    dir,
    'src/server.ts',
    "import { useOther, cloneTwo } from './server/mono.ts'\nconsole.log(useOther(), cloneTwo([]))\n",
  )
  manifest(dir, [FROM, OTHER])
  const compilerOptions = {
    strict: true,
    noUncheckedIndexedAccess: true,
    noEmit: true,
    allowImportingTsExtensions: true,
  }
  write(
    dir,
    'tsconfig.strict.json',
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'ESNext',
        ...compilerOptions,
        moduleResolution: 'bundler',
        lib: ['ES2022', 'DOM'],
        types: [],
      },
      include: ['src/**/*.ts'],
    }),
  )
  write(
    dir,
    'scripts/lossless-binding-pending.json',
    JSON.stringify({ version: 1, description: 'fixture', pending: { [FROM]: 99 } }),
  )
  write(dir, 'scripts/path-moves.json', JSON.stringify({ version: 1, moves: [] }))
  write(dir, 'scripts/path-moves.d/.gitkeep', '')
  const boots: Array<[CliMain, string[]]> = [
    [statusLiterals, ['--root', dir, '--write-baseline', 'scripts/status-literals-baseline.json']],
    [arbitraryCaps, ['--root', dir, '--update-baseline', '--force-init']],
    [semanticRegex, ['--root', dir, '--update-baseline', '--force-init']],
    [strictScope, [...CHECKS['strict-scope']!(dir)[1], '--update-baseline']],
    [losslessBinding, ['--root', dir, '--write-pending']],
    [clones, ['--root', dir, '--write-baseline']],
    [
      functionGrowth,
      CHECKS['function-growth']!(dir)[1].map(a => (a === '--baseline' ? '--write-baseline' : a)),
    ],
  ]
  for (const r of await Promise.all(boots.map(([main, args]) => run(main, args))))
    assert.equal(r.status, 0, r.out)
  const pending = JSON.parse(
    readFileSync(join(dir, 'scripts/lossless-binding-pending.json'), 'utf8'),
  ).pending
  assert.deepEqual(pending, { [FROM]: 2 }, 'the pre-split lossy reads are pinned on the monolith')
  return dir
}

let preTree: Promise<string> | undefined
/** The pre-split tree is read-only (variants copy it), so every test shares one bootstrap. */
const sharedPreSplit = (): Promise<string> => (preTree ??= preSplitTree())

type Variant = 'pure' | 'plusOne' | 'unmovedGrowth' | 'logicShim' | 'noLedger'
/** Copy the pre-split tree and apply a verbatim split variant (ledger only in the drop-in dir). */
function splitVariant(pre: string, v: Variant): string {
  const dir = tempDir(`pool-${v}-`)
  cpSync(pre, dir, { recursive: true })
  write(
    dir,
    FROM,
    v === 'logicShim' ? `${SHIM}export const extra = (s: string) => s.trim()\n` : SHIM,
  )
  write(dir, TO_A, `${PART_A('../other.ts')}\n${v === 'plusOne' ? `${hits('C')}\n` : ''}`)
  write(dir, TO_B, `${PART_B}\n`)
  if (v === 'unmovedGrowth')
    write(dir, OTHER, `${OTHER_SOURCE}${hits('D')}\n${CLONE_BODY('cloneThree')}\n`)
  manifest(dir, MANIFEST_SPLIT)
  if (v !== 'noLedger') write(dir, DROP_IN, JSON.stringify(LIVE_LEDGER))
  return dir
}

describe('scripts/path-moves.d drop-in ledgers', () => {
  it('merges sorted drop-ins after the main ledger and ignores non-JSON files', () => {
    const dir = tempDir('dropin-')
    const mv = (from: string, to: string) => ({
      from,
      to,
      wave: 'W1',
      shimExpiresWave: 'W4-D',
      kind: 'move',
    })
    write(
      dir,
      'scripts/path-moves.json',
      JSON.stringify({ version: 1, moves: [mv('src/a.ts', 'src/a2.ts')] }),
    )
    write(
      dir,
      'scripts/path-moves.d/b.json',
      JSON.stringify({ version: 1, moves: [mv('src/c.ts', 'src/c2.ts')] }),
    )
    write(dir, 'scripts/path-moves.d/a.json', JSON.stringify(LIVE_LEDGER))
    write(dir, 'scripts/path-moves.d/.gitkeep', '')
    const ledger = loadMoveLedger(dir)
    assert.deepEqual(
      ledger.moves.map(m => m.to),
      ['src/a2.ts', TO_A, TO_B, 'src/c2.ts'],
    )
    assert.deepEqual(loadRepoMoveLedger(dir).moves, ledger.moves)
    rmSync(join(dir, 'scripts/path-moves.json'))
    assert.throws(() => loadMoveLedger(dir), /move ledger not found/)
    assert.equal(
      loadMoveLedger(dir, undefined, { allowMissing: true }).moves.length,
      3,
      'drop-ins load without a main ledger',
    )
  })

  it('fails closed on cross-file duplicates, mixed liveShimUntil, malformed JSON, or a non-directory drop-in path', () => {
    const dir = tempDir('dropin-bad-')
    write(dir, 'scripts/path-moves.json', JSON.stringify({ version: 1, moves: [live(TO_A)] }))
    write(dir, 'scripts/path-moves.d/x.json', JSON.stringify({ version: 1, moves: [live(TO_A)] }))
    assert.throws(
      () => loadMoveLedger(dir),
      /path-moves\.d\/\{x\.json\}.*duplicate \(from, to\) pair/,
    )
    write(
      dir,
      'scripts/path-moves.d/x.json',
      JSON.stringify({ version: 1, moves: [live(TO_B, { liveShimUntil: 'c63-w2z' })] }),
    )
    assert.throws(() => loadMoveLedger(dir), /must share one 'liveShimUntil'/)
    write(dir, 'scripts/path-moves.d/x.json', '{')
    assert.throws(() => loadMoveLedger(dir), /scripts\/path-moves\.d\/x\.json: invalid JSON/)
    write(
      dir,
      'scripts/path-moves.d/x.json',
      JSON.stringify({ version: 1, moves: [{ ...live(TO_B), kind: 'move' }] }),
    )
    assert.throws(
      () => loadMoveLedger(dir),
      /scripts\/path-moves\.d\/x\.json: moves\[0\]: 'liveShimUntil' must be/,
    )
    rmSync(join(dir, 'scripts/path-moves.d'), { recursive: true })
    write(dir, 'scripts/path-moves.d', '')
    assert.throws(() => loadMoveLedger(dir), /drop-in path must be a directory/)
  })

  it('path-aliases --validate checks drop-in live shims on disk (real process)', async () => {
    const pre = await sharedPreSplit()
    const [pure, logic] = [splitVariant(pre, 'pure'), splitVariant(pre, 'logicShim')]
    const validate = (d: string) => run(pathAliases, ['--validate', '--root', d])
    const [ok, bad] = await Promise.all([validate(pure), validate(logic)])
    const smoke = spawnSync(
      process.execPath,
      ['scripts/lib/path-aliases.ts', '--validate', '--root', pure],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: { ...process.env, ...env },
      },
    )
    assert.equal(smoke.status, ok.status, smoke.stderr)
    assert.equal(smoke.stdout, ok.out)
    assert.equal(ok.status, 0, ok.out)
    assert.match(ok.out, /path-moves: PASS \(2 ledger entries\)/)
    assert.equal(bad.status, 1)
    assert.match(bad.out, /not a pure re-export shim/)
  })
})

describe('live-shim pooling helper', () => {
  it('pools only validated groups: net-zero passes, +1 fails, unmoved growth fails, refused groups stay per-file', async () => {
    const pre = await sharedPreSplit()
    const pooling = loadLiveShimPooling(splitVariant(pre, 'pure'))
    assert.deepEqual(liveShimGroupFiles(TO_B, pooling), [FROM, TO_A, TO_B])
    assert.deepEqual(liveShimGroupFiles(OTHER, pooling), [OTHER])
    const baseline = { [FROM]: 4, [OTHER]: 1 }
    assert.deepEqual(
      comparePooledCounts({ [TO_A]: 2, [TO_B]: 2, [OTHER]: 1 }, baseline, pooling),
      [],
    )
    assert.deepEqual(
      comparePooledCounts({ [TO_A]: 3, [TO_B]: 2, [OTHER]: 2 }, baseline, pooling).map(d => [
        d.key,
        d.pooled,
        d.baseline,
        d.current,
      ]),
      [
        [FROM, true, 4, 5],
        [OTHER, false, 1, 2],
      ],
    )
    const refused = loadLiveShimPooling(splitVariant(pre, 'logicShim'))
    assert.equal(refused.members.size, 0)
    assert.match(refused.refused.join('\n'), /not a pure re-export shim/)
    assert.deepEqual(
      comparePooledCounts({ [TO_A]: 2, [TO_B]: 2 }, { [FROM]: 4 }, refused).map(d => d.key),
      [FROM, TO_A, TO_B],
    )
  })
})

describe(
  'per-file baseline ratchets pool a live-shim split (in-process CLI matrix)',
  { concurrency: true },
  () => {
    for (const [name, check] of Object.entries(CHECKS)) {
      it(`${name}: a verbatim split passes with no baseline edit; +1 / unmoved growth / logic shim / no ledger fail`, async () => {
        const pre = await sharedPreSplit()
        const variants: Variant[] = ['pure', 'plusOne', 'unmovedGrowth', 'logicShim', 'noLedger']
        const results = await Promise.all(
          variants.map(v => {
            const [main, args] = check(splitVariant(pre, v))
            return run(main, args)
          }),
        )
        const [pure, ...failing] = results
        assert.equal(pure!.status, 0, `${name} pure split:\n${pure!.out}`)
        failing.forEach((r, i) => {
          // `plusOne` adds short non-clone lines inside the group: function growth pools over-limit LOC mass (covered by
          // its own +1-line case below) and a clone confined to one live-shim group was an intra-monolith clone.
          if ((name === 'function-growth' || name === 'clones') && variants[i + 1] === 'plusOne')
            return
          assert.notEqual(r.status, 0, `${name} ${variants[i + 1]} must fail closed:\n${r.out}`)
          assert.doesNotMatch(
            r.out,
            /^\s+at .+:\d+:\d+\)?$/m,
            `${name} ${variants[i + 1]} must fail by verdict, not crash`,
          )
        })
      })
    }

    it('function-growth: +1 line in a moved baselined function fails the pooled group', async () => {
      const dir = splitVariant(await sharedPreSplit(), 'pure')
      const grown = PART_A('../other.ts').replace(
        '  let total = 0\n',
        '  let total = 0\n  total += 1\n',
      )
      write(dir, TO_A, `${grown}\n`)
      const [main, args] = CHECKS['function-growth']!(dir)
      const r = await run(main, args)
      assert.notEqual(r.status, 0, r.out)
    })

    it('lossless-binding --write-pending re-keys a conserved pooled group onto the split targets', async () => {
      const dir = splitVariant(await sharedPreSplit(), 'pure')
      const w = await run(losslessBinding, ['--root', dir, '--write-pending'])
      assert.equal(w.status, 0, w.out)
      const pending = JSON.parse(
        readFileSync(join(dir, 'scripts/lossless-binding-pending.json'), 'utf8'),
      ).pending
      assert.deepEqual(pending, { [TO_A]: 1, [TO_B]: 1 })
    })

    it('check-unwired: a baselined monolith cycle routed through a split target is the same cycle', async () => {
      const pre = await sharedPreSplit()
      const preCycles = runUnwiredCheck({
        rootDir: pre,
        baseline: { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [] },
      })
      assert.equal(preCycles.newCycles.length, 1)
      const baseline = {
        version: 1 as const,
        allowedCycles: preCycles.newCycles,
        keepUnwired: [],
        baselinedExports: [],
      }
      const pure = splitVariant(pre, 'pure')
      assert.deepEqual(runUnwiredCheck({ rootDir: pure, baseline }).newCycles, [])
      assert.notDeepEqual(
        runUnwiredCheck({ rootDir: splitVariant(pre, 'logicShim'), baseline }).newCycles,
        [],
      )
      const ledger = parseMoveLedger(LIVE_LEDGER)
      const cycle = `${OTHER} -> ${FROM} -> ${TO_A} -> ${OTHER}`
      const pooling = loadLiveShimPooling(pure, ledger)
      const baselined = canonicalizeCycle(preCycles.newCycles[0]!, ledger, pooling)
      assert.equal(canonicalizeCycle(cycle, ledger, pooling), baselined)
      assert.notEqual(canonicalizeCycle(cycle, ledger), baselined, 'no pooling: a new cycle')
    })
  },
)
