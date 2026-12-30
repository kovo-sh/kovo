/** Small checkouts that run the real scripts/kernel-tp-invariance-fuzzer.mts `--update-baseline` over a few corpus cases. */
import { cpSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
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

/** What the checkouts of one suite share: the CLI's libraries, `hum` the one noise family. */
const HUM_FAMILY = `import { appendFileSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
const { log, mutate: body } = JSON.parse(readFileSync(join(process.cwd(), 'hum.json'), 'utf8'))
const judge = new Function('subject', 'calls', 'first', body)
let first = null
const mutate = subject => {
  appendFileSync(log, '.')
  const calls = statSync(log).size
  first ??= subject
  return judge(subject, calls, first)
}
export const MUTATOR_FAMILY_MODULE = { kind: 'noise_preserve', order: 1, over: 'any', category: 'noise_hum',
  mutators: [{ name: 'hum', mutate }] }
`
const linkRepo = (dir: string, rels: readonly string[]) => {
  for (const rel of rels) symlinkSync(join(ROOT, rel), join(dir, rel))
}

/** `<root>/shared/scripts/lib`, made once: Node compiles one copy of the modules, not one per checkout. */
function sharedLib(root: string): string {
  const shared = join(root, 'shared')
  const lib = join(shared, 'scripts/lib')
  if (existsSync(lib)) return lib
  cpSync(join(ROOT, 'scripts/lib'), lib, {
    recursive: true,
    filter: src => !src.includes('clean-twin-mutators-noise-'),
  })
  mkdirSync(join(shared, 'tests'))
  linkRepo(shared, ['src', 'node_modules', 'package.json', 'tests/helpers'])
  writeFileSync(join(lib, 'clean-twin-mutators-noise-hum.mts'), HUM_FAMILY)
  return lib
}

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
  mkdirSync(join(dir, 'scripts'))
  cpSync(join(ROOT, CLI), join(dir, CLI))
  symlinkSync(sharedLib(root), join(dir, 'scripts/lib'))
  linkRepo(dir, ['src', 'node_modules', 'package.json', 'tests/helpers'])
  writeFileSync(join(dir, 'hum.json'), JSON.stringify({ log: callLog, mutate }))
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
