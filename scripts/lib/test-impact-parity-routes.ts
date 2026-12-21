/**
 * Scoped data routes for per-item parity registries under `tests/parity/**` (C103-W1-A, M4 / seam edge E1), and the
 * per-case parity corpus scope for added or modified cases (PARITY-PIN-SCOPE pick a, `corpusCaseScope`).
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

/** How a changed corpus case relates to the git base: absent there (added) or present at the same path (modified). */
export type CorpusCaseChange = 'added' | 'modified'

/** One changed corpus case or paired pin signature: its scoped route and how its corpus case changed. */
export interface CorpusCaseRoute {
  readonly route: ParityScopedRoute
  readonly change: CorpusCaseChange
}

/**
 * A corpus-only diff's per-file scoped routes, or `kernel-metadata` (the full kernel/parity suite) with why.
 * `universe` is read lazily (only for an all-corpus diff).
 */
export type CorpusCaseScope =
  | {
      readonly kind: 'case-scoped'
      readonly routes: ReadonlyMap<string, CorpusCaseRoute>
      /**
       * Parity shards owning none of the changed cases: the shard formula partitions the corpus by file name, so a
       * shard's walk of `tests/parity/corpus` skips every changed case. The only corpus-directory walkers the caller
       * may drop.
       */
      readonly partitionedShards: ReadonlySet<string>
    }
  | { readonly kind: 'kernel-metadata'; readonly reason: string }

/** Literal tokens naming a case document: its file name, stem, and declared `id` / `oracle` / `family` strings. */
function caseTokens(file: string, text: string, where: string): string[] {
  const name = basename(file)
  const doc = JSON.parse(text) as unknown
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc))
    throw new Error(`corpus case is not a JSON object (${where}): ${file}`)
  const fields = doc as Record<string, unknown>
  const declared = ['id', 'oracle', 'family'].map(k => fields[k])
  const tokens = [name, name.slice(0, -'.json'.length), ...declared]
  return tokens.filter((t): t is string => typeof t === 'string' && t.length > 0)
}

/** A file's blob at `baseRef` (it is listed there). A Git error throws (callers fail closed). */
const baseBlob = (root: string, file: string, baseRef: string): string =>
  execFileSync('git', ['cat-file', 'blob', `${baseRef}:${file}`], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })

/**
 * PARITY-PIN-SCOPE pick a: when EVERY changed file is a `tests/parity/corpus/<case>.json` that is a regular file on
 * disk (added: absent from the git base; modified: present at the same path in the base), or (G1) a
 * `tests/parity/pin-signatures/<case>.json` absent from the git base and a regular file on disk whose
 * `tests/parity/corpus/<case>.json` is ADDED in the same diff, and at least one corpus case changed, each case (and
 * its paired signature) routes `scoped` to its owning cross-oracle parity shard (fixed by the unchanged file name),
 * the shards' index pin, the case's parity-pin guards (`pinGuards`: the corpus data route's suites), and the fast tests
 * naming the case (file name, stem, `id`, `oracle` / `family`; a modified case unions the tokens of its base and head
 * blobs, so an edited `id` selects the suites naming either id). Every other walker of the corpus directory still
 * observes the case: the caller seeds them from the import graph and drops only `partitionedShards`. Anything else (no
 * git base, a deleted case or the old side of a rename, a modified / deleted / orphan pin signature, a signature paired
 * with a modified case, any other co-changed file, a non-contiguous shard set, a missing guard, an unreadable case or
 * base blob, a Git error) keeps the `kernel-metadata` route: all shards and the whole kernel/parity suite.
 */
export function corpusCaseScope(
  root: string,
  changed: readonly string[],
  base: ChangeBase,
  universe: () => readonly string[],
  pinGuards: (file: string) => readonly string[],
): CorpusCaseScope {
  const keep = (reason: string): CorpusCaseScope => ({ kind: 'kernel-metadata', reason })
  if (base.kind !== 'git') return keep('no git change base')
  if (changed.length === 0) return keep('empty diff')
  const other = changed.find(
    f => !PARITY_CORPUS_FILE_RE.test(f) && !PARITY_PIN_SIGNATURE_RE.test(f),
  )
  if (other !== undefined) return keep(`co-changed non-corpus file: ${other}`)
  const cases = changed.filter(f => PARITY_CORPUS_FILE_RE.test(f))
  if (cases.length === 0) return keep('pin-signature diff without a changed corpus case')
  const caseSet = new Set(cases)
  /** A pin signature pairs only with its same-named corpus case added in this diff. */
  const pairedCase = (sig: string): string => CORPUS_DIR + sig.slice(PIN_SIGNATURE_DIR.length)
  const orphan = changed.find(f => PARITY_PIN_SIGNATURE_RE.test(f) && !caseSet.has(pairedCase(f)))
  if (orphan !== undefined)
    return keep(`pin signature without a paired added corpus case: ${orphan}`)
  try {
    const changes = new Map<string, CorpusCaseChange>()
    for (const f of changed) {
      const listed = inBaseTree(root, f, base.ref)
      const isCase = PARITY_CORPUS_FILE_RE.test(f)
      const what = isCase ? 'corpus file' : 'pin signature'
      if (listed === null) return keep(`deleted / non-regular ${what}: ${f}`)
      if (listed && !isCase) return keep(`modified ${what}: ${f}`)
      changes.set(f, listed ? 'modified' : 'added')
    }
    const pairedModified = changed.find(
      f => PARITY_PIN_SIGNATURE_RE.test(f) && changes.get(pairedCase(f)) !== 'added',
    )
    if (pairedModified !== undefined)
      return keep(`pin signature paired with a modified corpus case: ${pairedModified}`)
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
    const routes = new Map<string, CorpusCaseRoute>()
    const owning = new Set<string>()
    for (const f of changed) {
      const guards = [indexPin, ...pinGuards(f)]
      const missing =
        pinGuards(f).length === 0 ? 'no parity-pin guard' : guards.find(g => !sources.has(g))
      if (missing !== undefined)
        return keep(`corpus guard missing from the fast universe: ${missing}`)
      // A paired signature shares its case's shard and naming suites (the case is the one sharded fixture).
      const corpusCase = PARITY_CORPUS_FILE_RE.test(f) ? f : pairedCase(f)
      const change = changes.get(corpusCase)!
      const shard = byIndex.get(parityShardOf(basename(corpusCase), shardCount))!
      const head = caseTokens(corpusCase, readFileSync(join(root, corpusCase), 'utf8'), 'head')
      const prior =
        change === 'modified'
          ? caseTokens(corpusCase, baseBlob(root, corpusCase, base.ref), `base ${base.ref}`)
          : []
      const tokens = [...new Set([...head, ...prior])]
      const naming = tests.filter(t => tokens.some(tok => sources.get(t)!.includes(tok)))
      routes.set(f, { route: { mode: 'scoped', tests: [shard, ...guards, ...naming] }, change })
      owning.add(shard)
    }
    const partitionedShards = new Set([...byIndex.values()].filter(s => !owning.has(s)))
    return { kind: 'case-scoped', routes, partitionedShards }
  } catch (err) {
    return keep(`corpus-case check failed (fail-closed): ${(err as Error)?.message ?? err}`)
  }
}

/**
 * The selector reason suffix for a case-scoped corpus diff: `; added parity corpus: <f> -> <shard>, ...` for added
 * cases (and paired signatures) and one `; modified corpus file: <f> -> <shard>` per modified case (the daily
 * modified-corpus count greps this literal). Empty when the diff is not case-scoped.
 */
export function corpusScopeReason(
  routes: ReadonlyMap<string, CorpusCaseRoute> | undefined,
): string {
  if (routes === undefined) return ''
  const entries = [...routes]
  const added = entries.filter(([, r]) => r.change === 'added')
  const modified = entries.filter(([, r]) => r.change === 'modified')
  const arrow = ([f, r]: readonly [string, CorpusCaseRoute]): string =>
    `${f} -> ${r.route.tests[0]}`
  return (
    (added.length > 0 ? `; added parity corpus: ${added.map(arrow).join(', ')}` : '') +
    modified.map(e => `; modified corpus file: ${arrow(e)}`).join('')
  )
}
