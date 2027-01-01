/**
 * Small runs of the real kernel fuzzer CLIs, for the suites that prove how a fuzzer is launched and how its result is read.
 * What the kernel does over the whole corpus is judged once per fuzzer: `tests/pre-enqueue-clean-twin-fuzz.test.ts` (clean
 * twins) and `tests/kernel-tp-invariance-corpus-replay.test.ts` (TP invariance).
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

import { parseBaseline } from '../../scripts/lib/tp-invariance-baseline.mts'
import type { CorpusCase } from '../../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(import.meta.dirname, '../..')
const CORPUS = join(ROOT, 'tests/parity/corpus')
const PRELOAD = pathToFileURL(join(import.meta.dirname, 'small-fuzz-run-preload.mjs')).href

/** `env` with the fuzzer's pool sized for a small run. */
export const smallPoolEnv = (env: Readonly<NodeJS.ProcessEnv>): NodeJS.ProcessEnv => ({
  ...env,
  NODE_OPTIONS: `${env.NODE_OPTIONS ?? ''} --import=${PRELOAD}`.trim(),
})

/** {@link smallPoolEnv}, the fuzzer reading its corpus from `corpusDir`. */
export const smallRunEnv = (
  env: Readonly<NodeJS.ProcessEnv>,
  corpusDir: string,
): NodeJS.ProcessEnv => ({ ...smallPoolEnv(env), KOVO_TEST_FUZZ_CORPUS_DIR: corpusDir })

/** `dir`, created to hold a copy of the corpus files `names`. */
export function corpusDirOf(dir: string, names: readonly string[]): string {
  mkdirSync(dir, { recursive: true })
  for (const name of names) copyFileSync(join(CORPUS, name), join(dir, name))
  return dir
}

/** TP / clean-twin pairs of a small TP-invariance corpus: enough recorded drops to overflow a rejection excerpt. */
const WIRE_PAIRS = 3

/**
 * A clean twin (beside the true positive of its archetype) whose nested route is the only replay of the TP-invariance
 * suites that reaches the composite adapter's bound object id check.
 */
const BOUND_ID_PAIR = [
  'r305-w3-07-trpc-anon-batch-at-cap-refused-tp',
  'r305-w3-07-trpc-anon-batch-past-cap-served-fp',
]

/**
 * Corpus files on which the real TP-invariance fuzzer still passes with no lane idle, read off its own baseline: causal
 * cases that together realize every benign-noise mutator, and the wire TPs with the most recorded drops, each with the
 * clean twin of its archetype. A smaller corpus only drops cells of the fixtures it leaves out (the sampler ranks each
 * fixture on its own), so every recorded cell of a kept fixture is replayed.
 */
export function smallTpCorpusFiles(): string[] {
  const { fn, ok } = parseBaseline(
    JSON.parse(readFileSync(join(ROOT, 'scripts/tp-invariance-baseline.json'), 'utf8')) as unknown,
  )
  /** `<transform>::<case id>[#<pin id>]`. */
  const cells = (keys: readonly string[]) =>
    keys.map(key => {
      const [transform, fixture] = key.split('::') as [string, string]
      return { transform, caseId: fixture.split('#')[0]!, noise: transform.startsWith('noise.') }
    })
  const byMembers = (groups: Map<string, unknown[]>) =>
    [...groups].toSorted((a, b) => b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1))

  const survived = Map.groupBy(
    cells(ok).filter(c => c.noise),
    c => c.caseId,
  )
  const idle = new Set([...survived.values()].flat().map(c => c.transform))
  const noise: string[] = []
  for (const [caseId] of byMembers(survived)) {
    const realized = survived.get(caseId)!.filter(c => idle.has(c.transform))
    if (realized.length > 0) noise.push(caseId)
    for (const c of realized) idle.delete(c.transform)
  }

  const read = (id: string) =>
    JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
  const wire: string[] = []
  const dropped = Map.groupBy(
    cells(fn).filter(c => !c.noise),
    c => c.caseId,
  )
  for (const [caseId] of byMembers(dropped)) {
    if (wire.length === 2 * WIRE_PAIRS) break
    const twin = caseId.replace(/-tp$/, '-fp')
    if (twin === caseId || !existsSync(join(CORPUS, `${twin}.json`))) continue
    if (read(twin).archetype === read(caseId).archetype) wire.push(caseId, twin)
  }
  if (noise.length === 0 || wire.length === 0)
    throw new Error('the TP-invariance baseline names no noise case or no TP with a clean twin')
  return [...new Set([...noise, ...wire, ...BOUND_ID_PAIR])].map(id => `${id}.json`)
}
