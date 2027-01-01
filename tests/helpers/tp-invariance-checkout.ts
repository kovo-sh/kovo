/** Small checkouts that run `--update-baseline` of scripts/kernel-tp-invariance-fuzzer.mts in this process, over a few corpus cases. */
import { cpSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after } from 'node:test'
import { pathToFileURL } from 'node:url'
import { BASELINE_SCHEMA, SAMPLER } from '../../scripts/lib/tp-invariance-baseline.mts'
import type { CorpusCase } from '../../scripts/lib/tp-invariance-replay.mts'
import type { createCleanTwinPool } from '../../scripts/lib/clean-twin-worker-pool.mts'
import { runCliInProcess } from './run-cli-in-process.ts'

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
let first = null
const mutate = subject => {
  const { log, mutate: body } = JSON.parse(readFileSync(join(process.cwd(), 'hum.json'), 'utf8'))
  appendFileSync(log, '.')
  const calls = statSync(log).size
  if (calls === 1) first = subject
  return new Function('subject', 'calls', 'first', body)(subject, calls, first)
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

type Pool = ReturnType<typeof createCleanTwinPool>
let pool: Pool | null = null
after(() => pool?.close())
/** One worker thread of the shared libraries for every run: it loads the kernel once and keeps nothing else of a run. */
async function sharedPool(lib: string): Promise<Pool> {
  const made = (await import(pathToFileURL(join(lib, 'clean-twin-worker-pool.mts')).href)) as {
    createCleanTwinPool: typeof createCleanTwinPool
  }
  return (pool ??= made.createCleanTwinPool(1))
}

/**
 * The CLI, its libraries and the real kernel over a corpus of a few cases, with one noise mutator (`mutate`, the
 * body of `subject => MutationResult`; `calls` counts the run's calls, `first` is the run's first subject) in place of the
 * registered noise families. The mutator's text and the count live in the checkout, which is the working folder of its runs:
 * the worker thread serves every checkout.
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
  const lib = sharedLib(root)
  symlinkSync(lib, join(dir, 'scripts/lib'))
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
  const update = async (ok: readonly string[] = [], flags: readonly string[] = []) => {
    const before = JSON.stringify({ schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok })
    writeFileSync(baseline, before)
    writeFileSync(callLog, '')
    // The checkout's own copy of the CLI: it finds its corpus and its baseline beside itself.
    const script = join(dir, CLI)
    const { main } = (await import(pathToFileURL(script).href)) as {
      main: (argv: readonly string[], pool: Pool) => Promise<number>
    }
    const shared = await sharedPool(lib)
    const args = ['--no-combos', '--update-baseline', ...flags]
    const res = await runCliInProcess(argv => main(argv, shared), args, { cwd: dir, script })
    return { ...res, unchanged: readFileSync(baseline, 'utf8') === before }
  }
  return { baseline, update }
}
