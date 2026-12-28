/** Small checkouts that run the real scripts/kernel-tp-invariance-fuzzer.mts `--update-baseline` over a few corpus cases. */
import { cpSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { BASELINE_SCHEMA, SAMPLER } from '../../scripts/lib/tp-invariance-baseline.mts'
import type { CorpusCase } from '../../scripts/lib/tp-invariance-replay.mts'
import { spawnAsync } from './spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '../..')
const CLI = 'scripts/kernel-tp-invariance-fuzzer.mts'
export const REPLAY_TP = 'tp-backfill-mass-assign-profile-billing-tier-tp'
/** Four causal pins of one proof family: the confirming one first, then three clean twins. */
export const SEALER_CASE = 'r305-p3-w0-causal-request-sealer-fp'
export const corpusCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(ROOT, `tests/parity/corpus/${id}.json`), 'utf8')) as CorpusCase

/**
 * The real CLI, its libraries and the real kernel over a corpus of a few cases, with one noise mutator (`mutate`, the
 * body of `subject => MutationResult`; `calls` counts the run's calls, `first` is the thread's first subject) in place of the
 * registered noise families. The count lives in the checkout: the gate draw and the exhaustive lane are two pool jobs, and
 * either may land on a fresh worker.
 */
export function miniCheckout(
  root: string,
  name: string,
  mutate: string,
  extra: readonly CorpusCase[] = [],
) {
  const dir = join(root, name)
  const corpusDir = join(dir, 'tests/parity/corpus')
  const callLog = join(dir, 'mutator-calls.log')
  mkdirSync(corpusDir, { recursive: true })
  cpSync(join(ROOT, CLI), join(dir, CLI))
  cpSync(join(ROOT, 'scripts/lib'), join(dir, 'scripts/lib'), {
    recursive: true,
    filter: src => !src.includes('clean-twin-mutators-noise-'),
  })
  for (const rel of ['src', 'node_modules', 'package.json', 'tests/helpers'])
    symlinkSync(join(ROOT, rel), join(dir, rel))
  writeFileSync(
    join(dir, 'scripts/lib/clean-twin-mutators-noise-hum.mts'),
    `import { appendFileSync, statSync } from 'node:fs'\nconst log = ${JSON.stringify(callLog)}\n` +
      `let first = null\nconst mutate = subject => {\n  appendFileSync(log, '.')\n` +
      `  const calls = statSync(log).size\n  first ??= subject\n  ${mutate}\n}\n` +
      `export const MUTATOR_FAMILY_MODULE = { kind: 'noise_preserve', order: 1, over: 'any', category: 'noise_hum',\n` +
      `  mutators: [{ name: 'hum', mutate }] }\n`,
  )
  const tp = corpusCase(REPLAY_TP)
  const rejecting = {
    ...tp,
    id: 'rejecting-twin',
    side: 'fp' as const,
    expected: { confirmed: false },
    exchanges: tp.exchanges.map(x => ({ ...x, status: 403, body: '{"error":"forbidden"}' })),
  }
  for (const c of [tp, rejecting, corpusCase(SEALER_CASE), ...extra])
    writeFileSync(join(corpusDir, `${c.id}.json`), JSON.stringify(c))
  const baseline = join(dir, 'scripts/tp-invariance-baseline.json')
  const update = async (
    t: TestContext,
    ok: readonly string[] = [],
    flags: readonly string[] = [],
  ) => {
    const before = JSON.stringify({ schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok })
    writeFileSync(baseline, before)
    writeFileSync(callLog, '')
    const cli = join(dir, CLI)
    const res = await spawnAsync(
      t,
      process.execPath,
      [cli, '--no-combos', '--update-baseline', ...flags],
      { cwd: dir, timeout: 30_000 },
    )
    return { ...res, unchanged: readFileSync(baseline, 'utf8') === before }
  }
  return { baseline, update }
}
