/**
 * Scoped data routes for per-item parity registries under `tests/parity/**` (C103-W1-A, M4 / seam edge E1), and the
 * added-only parity corpus scope (PARITY-PIN-SCOPE pick a, `addedCorpusScope`).
 *
 * Kept beside `scripts/lib/test-impact-routes.mts` (whose `dataFileRoute` consults these rows) so the selector
 * hub does not grow. A TP scenario record (`tests/parity/tp-scenarios/<file>.json`, flat only) routes strictly to the
 * scenario floor suite (the R4 active floor through both the scenario gate and the zero-contention registry gate);
 * nested paths and every other `tests/parity/**` file keep
 * their existing routing (corpus/pin-signatures kernel metadata, otherwise FULL). Gate tooling such as
 * `scripts/check-tp-scenarios.ts` is code, not data, so it never matches here and stays FULL via the selector's
 * gate-tooling trigger.
 *
 * The row is structurally a `ScriptsJsonRoute` scoped row; it is declared without importing `test-impact-routes.mts` so the
 * helper adds no import cycle.
 */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import type { ChangeBase } from './test-impact-barrel-symbols.mts'

interface ParityScopedRoute {
  readonly mode: 'scoped'
  readonly tests: readonly [string, ...string[]]
}

/** Flat TP scenario records only: a nested path is not a scenario and keeps the parity-corpus FULL routing. */
const TP_SCENARIO_RECORD_RE = /^tests\/parity\/tp-scenarios\/[^/]+\.json$/

/** Guard suite for a TP scenario record edit: the active-floor negative controls of both composing gates. */
const TP_SCENARIO_DATA_ROUTE: ParityScopedRoute = {
  mode: 'scoped',
  tests: ['tests/check-tp-scenarios-floor.test.ts'],
}

/**
 * A TP scenario record is also observed by every walker of `tests/parity/tp-scenarios` (the clean-twin fuzzer, the
 * recall-stack suites): the caller seeds them from the import graph's directory references, like an added corpus case.
 */
export const isTpScenarioRecord = (file: string): boolean => TP_SCENARIO_RECORD_RE.test(file)

export const PARITY_DATA_PATTERN_ROUTES: ReadonlyArray<readonly [RegExp, ParityScopedRoute]> = [
  [TP_SCENARIO_RECORD_RE, TP_SCENARIO_DATA_ROUTE],
]

/**
 * Whether `file` is a regular file in the working tree and listed in `baseRef`'s tree, or null when it is not a
 * regular working-tree file (deleted, a symlink, a directory). An unresolvable base ref throws (callers fail closed).
 */
export function inBaseTree(root: string, file: string, baseRef: string): boolean | null {
  if (!lstatSync(join(root, file), { throwIfNoEntry: false })?.isFile()) return null
  const listed = execFileSync('git', ['ls-tree', '-z', '--end-of-options', baseRef, '--', file], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return listed.length > 0
}

const PARITY_CORPUS_FILE_RE = /^tests\/parity\/corpus\/[^/]+\.json$/
const PARITY_PIN_SIGNATURE_RE = /^tests\/parity\/pin-signatures\/[^/]+\.json$/
const CORPUS_DIR = 'tests/parity/corpus/'
const PIN_SIGNATURE_DIR = 'tests/parity/pin-signatures/'
const PARITY_SHARD_RE = /^tests\/dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/
/** A shard file's index pin: `<pin>-shard-<k>.test.ts` -> `<pin>.test.ts` (the partition / index guard). */
const SHARD_SUFFIX_RE = /-shard-(?:0|[1-9][0-9]*)(\.test\.ts)$/

/** The owning shard of a corpus fixture: the exact formula of `tests/helpers/dj-prove-cross-oracle-parity.ts`. */
export const parityShardOf = (fileName: string, shards: number): number =>
  createHash('sha256').update(fileName).digest().readUInt32BE(0) % shards

/**
 * An added-only corpus diff's per-file scoped routes, or `kernel-metadata` (the full kernel/parity suite) with why.
 * `universe` is read lazily (only for an all-corpus diff).
 */
export type AddedCorpusScope =
  | {
      readonly kind: 'added-only'
      readonly routes: ReadonlyMap<string, ParityScopedRoute>
      /**
       * Parity shards owning none of the added cases: the shard formula partitions the corpus, so a shard's walk of
       * `tests/parity/corpus` skips every added case. The only corpus-directory walkers the caller may drop.
       */
      readonly partitionedShards: ReadonlySet<string>
    }
  | { readonly kind: 'kernel-metadata'; readonly reason: string }

/** Literal tokens naming a case: its file name, stem, and declared `id` / `oracle` / `family` strings. */
function caseTokens(root: string, file: string): string[] {
  const name = basename(file)
  const doc = JSON.parse(readFileSync(join(root, file), 'utf8')) as unknown
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc))
    throw new Error(`corpus case is not a JSON object: ${file}`)
  const fields = doc as Record<string, unknown>
  const declared = ['id', 'oracle', 'family'].map(k => fields[k])
  const tokens = [name, name.slice(0, -'.json'.length), ...declared]
  return [...new Set(tokens.filter((t): t is string => typeof t === 'string' && t.length > 0))]
}

/**
 * PARITY-PIN-SCOPE pick a: when EVERY changed file is a `tests/parity/corpus/<case>.json` absent from the git base
 * and a regular file on disk, or (G1) a `tests/parity/pin-signatures/<case>.json` absent from the git base and a
 * regular file on disk whose `tests/parity/corpus/<case>.json` is added in the same diff, and at least one corpus
 * case is added, each case (and its paired signature) routes `scoped` to its owning cross-oracle parity shard, the shards' index pin,
 * the case's parity-pin guards (`pinGuards`: the corpus data route's suites), and the
 * fast tests naming the case (file name, stem, `id`, `oracle` / `family`). Every other walker of the corpus directory
 * still observes the case: the caller seeds them from the import graph and drops only `partitionedShards`. Anything else (no git base, a modified or
 * deleted case, a modified / deleted / orphan pin signature or any other co-changed file, a non-contiguous shard set, a missing guard, an
 * unreadable case, a Git error) keeps the `kernel-metadata` route: all shards and the whole kernel/parity suite.
 */
export function addedCorpusScope(
  root: string,
  changed: readonly string[],
  base: ChangeBase,
  universe: () => readonly string[],
  pinGuards: (file: string) => readonly string[],
): AddedCorpusScope {
  const keep = (reason: string): AddedCorpusScope => ({ kind: 'kernel-metadata', reason })
  if (base.kind !== 'git') return keep('no git change base')
  if (changed.length === 0) return keep('empty diff')
  const other = changed.find(
    f => !PARITY_CORPUS_FILE_RE.test(f) && !PARITY_PIN_SIGNATURE_RE.test(f),
  )
  if (other !== undefined) return keep(`co-changed non-corpus file: ${other}`)
  const cases = changed.filter(f => PARITY_CORPUS_FILE_RE.test(f))
  if (cases.length === 0) return keep('pin-signature diff without an added corpus case')
  const caseSet = new Set(cases)
  /** A pin signature pairs only with its same-named corpus case added in this diff. */
  const pairedCase = (sig: string): string => CORPUS_DIR + sig.slice(PIN_SIGNATURE_DIR.length)
  const orphan = changed.find(f => PARITY_PIN_SIGNATURE_RE.test(f) && !caseSet.has(pairedCase(f)))
  if (orphan !== undefined)
    return keep(`pin signature without a paired added corpus case: ${orphan}`)
  try {
    for (const f of changed) {
      const listed = inBaseTree(root, f, base.ref)
      const what = PARITY_CORPUS_FILE_RE.test(f) ? 'corpus file' : 'pin signature'
      if (listed !== false)
        return keep(`${listed === null ? 'deleted / non-regular' : 'modified'} ${what}: ${f}`)
    }
    const tests = universe()
    const byIndex = new Map(
      tests.flatMap(t => {
        const m = PARITY_SHARD_RE.exec(t)
        return m === null ? [] : [[Number(m[1]), t] as const]
      }),
    )
    const shardCount = byIndex.size
    if (shardCount === 0 || [...byIndex.keys()].some(k => k >= shardCount))
      return keep(
        `parity shard files are not a contiguous 0..N-1 set: ${[...byIndex.keys()].join(',')}`,
      )
    const indexPin = byIndex.get(0)!.replace(SHARD_SUFFIX_RE, '$1')
    const sources = new Map(tests.map(t => [t, readFileSync(join(root, t), 'utf8')]))
    const routes = new Map<string, ParityScopedRoute>()
    const owning = new Set<string>()
    for (const f of changed) {
      const guards = [indexPin, ...pinGuards(f)]
      const missing =
        pinGuards(f).length === 0 ? 'no parity-pin guard' : guards.find(g => !sources.has(g))
      if (missing !== undefined)
        return keep(`corpus guard missing from the fast universe: ${missing}`)
      // A paired signature shares its case's shard and naming suites (the case is the one sharded fixture).
      const corpusCase = PARITY_CORPUS_FILE_RE.test(f) ? f : pairedCase(f)
      const shard = byIndex.get(parityShardOf(basename(corpusCase), shardCount))!
      const tokens = caseTokens(root, corpusCase)
      const naming = tests.filter(t => tokens.some(tok => sources.get(t)!.includes(tok)))
      routes.set(f, { mode: 'scoped', tests: [shard, ...guards, ...naming] })
      owning.add(shard)
    }
    const partitionedShards = new Set([...byIndex.values()].filter(s => !owning.has(s)))
    return { kind: 'added-only', routes, partitionedShards }
  } catch (err) {
    return keep(`added-corpus check failed (fail-closed): ${(err as Error)?.message ?? err}`)
  }
}
