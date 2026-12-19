/**
 * Real-process guard (GATE-RESERVE b): a gate typecheck seeded with ANOTHER gate directory's buildinfo really reuses it.
 *
 * Gate A typechecks a fixture project cold with worker-gate's exact incremental tsc argv and publishes its buildinfo
 * through scripts/lib/tsc-seed.mts; gate B (a different, deeper directory, one file body edited) installs that seed and
 * runs the same argv. tsc's own `--diagnostics` `Types` count -- folded into the gate's one-line summary by
 * scripts/lib/gate-tsc-stats.sh tsc_stats_split -- is deterministic and proves the reuse: the seeded gate re-creates
 * only the edited file's types, while an unseeded control gate on the same tree re-creates the whole program's.
 * A broken re-anchor (paths baked to gate A's dir) or compiler-option drift would leave gate B at the cold count.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TSC_SEED = join(ROOT, 'scripts/lib/tsc-seed.mts')
const STATS_LIB = join(ROOT, 'scripts/lib/gate-tsc-stats.sh')
/** The gate helper's incremental argv shape (scripts/lib/incremental-tsc.mts writes buildinfo at the same `.kovo/` depth). */
const GATE_TSC_ARGS = [
  '--noEmit',
  '--incremental',
  '--tsBuildInfoFile',
  '.kovo/tsc.tsbuildinfo',
  '--pretty',
  'false',
  '--diagnostics',
]
const MODULES = 24
const TSCONFIG = {
  compilerOptions: {
    target: 'ES2022',
    module: 'ESNext',
    moduleResolution: 'bundler',
    allowImportingTsExtensions: true,
    verbatimModuleSyntax: true,
    strict: true,
    skipLibCheck: true,
    noEmit: true,
    types: [],
    lib: ['ES2022'],
  },
  include: ['src'],
}

function scratch(t: TestContext): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, 'gate-tsc-reuse-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
}

/** A gate checkout: generic module chain m0..m<N-1> + an `app.ts` leaf, node_modules linked to this repo's tree. */
function gateCheckout(wt: string, appBanner: string): string {
  write(join(wt, 'tsconfig.json'), JSON.stringify(TSCONFIG))
  symlinkSync(join(ROOT, 'node_modules'), join(wt, 'node_modules'))
  for (let k = 0; k < MODULES; k++) {
    const prev = k === 0 ? '' : `import { step${k - 1} } from './m${k - 1}.ts'\n`
    const base = k === 0 ? 'xs' : `step${k - 1}(xs).map(b => b.value)`
    write(
      join(wt, 'src', `m${k}.ts`),
      `${prev}export interface Box${k}<T> { readonly value: T; readonly tags: ReadonlyMap<string, T[]> }\n` +
        `export function step${k}<T extends { id: number; name: string }>(xs: readonly T[]): Box${k}<T>[] {\n` +
        `  return ${base}.filter(x => x.id > ${k}).map(x => ({ value: x, tags: new Map([[x.name, [x]]]) }))\n` +
        `}\n`,
    )
  }
  write(
    join(wt, 'src', 'app.ts'),
    `import { step${MODULES - 1} } from './m${MODULES - 1}.ts'\n` +
      `const banner: string = ${JSON.stringify(appBanner)}\n` +
      `export const count = (): number => step${MODULES - 1}([{ id: 99, name: banner }]).length\n`,
  )
  return wt
}

/** Run the gate's incremental tsc in `wt`, fold its stats via tsc_stats_split, and return the summary + log. */
function gateTypecheck(wt: string): { types: number; summary: string; log: string } {
  const logFile = join(wt, 'tsc.log')
  const out = execFileSync(join(wt, 'node_modules/.bin/tsc'), GATE_TSC_ARGS, {
    cwd: wt,
    encoding: 'utf8',
    timeout: 60_000,
  })
  writeFileSync(logFile, out)
  const summary = execFileSync(
    'bash',
    ['-c', 'source "$1" && tsc_stats_split "$2"', '_', STATS_LIB, logFile],
    { encoding: 'utf8', timeout: 10_000 },
  ).trim()
  const types = Number(/ types=(\d+) /.exec(summary)?.[1] ?? Number.NaN)
  return { types, summary, log: readFileSync(logFile, 'utf8') }
}

function seed(args: string[]): string {
  return execFileSync(process.execPath, [TSC_SEED, ...args], {
    encoding: 'utf8',
    timeout: 30_000,
  }).trim()
}

test('a second gate dir reuses the first gate dir seed (tsc Types count far below the cold control)', t => {
  const base = scratch(t)
  const gateA = gateCheckout(join(base, 'gate-a', 'wt'), 'first')
  const cold = gateTypecheck(gateA)
  assert.match(
    cold.summary,
    /^typecheck: stats files=\d+ types=\d+ instantiations=\d+ parse=\S+ bind=\S+ check=\S+/,
  )
  assert.ok(cold.types > 0, cold.summary)
  assert.equal(cold.log.trim(), '', 'the stats block is folded out of the tsc log')

  const seedFile = join(base, 'cache', 'main.tsbuildinfo')
  const from = join(gateA, '.kovo/tsc.tsbuildinfo')
  seed(['publish', '--root', gateA, '--from', from, '--to', seedFile, '--sha', 'a'.repeat(40)])

  // Gate B: another directory at another depth, one file body edited since the seed.
  const gateB = gateCheckout(join(base, 'elsewhere', 'deeper', 'gate-b', 'wt'), 'second')
  const local = join(gateB, '.kovo/tsc.tsbuildinfo')
  assert.equal(
    seed(['install', '--root', gateB, '--local', local, seedFile]),
    `installed=${seedFile}`,
  )
  const seeded = gateTypecheck(gateB)

  // Control: the same tree as gate B with no seed is a full cold check.
  const control = gateTypecheck(gateCheckout(join(base, 'gate-c', 'wt'), 'second'))
  t.diagnostic(`cold: ${cold.summary}\nseeded: ${seeded.summary}\ncontrol: ${control.summary}`)
  assert.ok(control.types >= cold.types * 0.9, `${control.summary} vs ${cold.summary}`)
  assert.ok(
    seeded.types * 4 < control.types,
    `seeded gate re-created most of the program's types (seed not reused): ${seeded.summary} vs cold ${control.summary}`,
  )
})

test('tsc_stats_split keeps compiler errors as the log tail and reports the last stats block', t => {
  const base = scratch(t)
  const log = join(base, 'tsc.log')
  const block = (types: number) =>
    `Files:              7\nTypes:          ${types}\nMemory used:    123K\nParse time:        0.10s\n` +
    `Check time:        0.20s\nTotal time:        0.40s\n`
  const error = "src/a.ts(1,7): error TS2322: Type 'number' is not assignable to type 'string'."
  writeFileSync(
    log,
    `${error}\n${block(900)}typecheck: compiler rejected its buildinfo (x); running clean tsc\n${error}\n${block(40)}`,
  )
  const run = () =>
    execFileSync('bash', ['-c', 'source "$1" && tsc_stats_split "$2"', '_', STATS_LIB, log], {
      encoding: 'utf8',
    }).trim()
  assert.equal(
    run(),
    'typecheck: stats files=7 types=40 instantiations= parse=0.10s bind= check=0.20s total=0.40s memory=123K',
  )
  assert.equal(
    readFileSync(log, 'utf8'),
    `${error}\ntypecheck: compiler rejected its buildinfo (x); running clean tsc\n${error}\n`,
  )
  writeFileSync(log, `${error}\n`)
  assert.equal(run(), 'typecheck: stats unavailable (no tsc --diagnostics block)')
  assert.equal(readFileSync(log, 'utf8'), `${error}\n`)
})
