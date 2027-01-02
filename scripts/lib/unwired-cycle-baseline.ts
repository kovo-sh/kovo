/**
 * The `allowedCycles` half of the unwired ratchet: the shrink-only writer, and the base-tree read that tells an old
 * import cycle from a new one.
 */
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { gitOut } from './merge-infra-git.mts'
import { type PathMoveLedger, resolveHistoricalSources } from './path-aliases.ts'
import { canonicalizeCycle, cycleNodes } from './unwired-import-cycles.ts'
import { createUnwiredParser } from './unwired-parse-cache.ts'

/**
 * Shrink-only `allowedCycles` writer for `check-unwired.ts --write-baseline`.
 *
 * Ledger / live-shim canonicalization can pool many raw elementary cycles (e.g. every path through a split monolith)
 * onto ONE canonical cycle the base already allows. The writer must never expand such a grandfathered class back into
 * its raw members: it keeps the existing baseline entries (verbatim, one per canonical cycle) whose canonical cycle
 * still exists and prunes fixed ones, so `allowedCycles` only ever shrinks. Genuinely new cycles are refused upstream.
 */
export function shrinkOnlyAllowedCycles(
  existingAllowed: readonly string[],
  currentCycles: readonly string[],
  canon: (cycle: string) => string,
): string[] {
  const present = new Set(currentCycles.map(canon))
  const kept = new Map<string, string>()
  for (const entry of [...existingAllowed].sort()) {
    const k = canon(entry)
    if (present.has(k) && !kept.has(k)) kept.set(k, entry)
  }
  return [...kept.values()].sort()
}

/**
 * Which of `addedCycles` (entries the base's list does not hold) are cycles of the base tree itself. The scan stops
 * counting at a limit, so a cycle can be on the base and in neither its scan nor its list; deleting other cycles then
 * brings it into view.
 *
 * A cycle counts only when the base holds a closed walk of runtime imports through its files, in order. A file the base
 * has stands for itself; a file it lacks stands for a base file the move ledger says it came from, and for the SAME one
 * on both of its sides (two base files merged into one can close a cycle the base never had). The ledger-canonical form
 * is tried too, where a re-export shim left at a moved file's old path folds onto the file.
 *
 * Costs one git process, and none without an added cycle. Throws `MergeInfraFault` when git cannot read the base.
 */
export function cyclesOfBaseTree(
  root: string,
  baseRef: string,
  addedCycles: readonly string[],
  ledger: PathMoveLedger,
): string[] {
  if (addedCycles.length === 0) return []
  const scratch = mkdtempSync(join(resolveKovoTmpDir(), 'unwired-base-'))
  try {
    const tree = join(scratch, 'tree')
    mkdirSync(tree)
    // All of `src`, so a specifier resolves as it does on the base. The private index keeps the checkout's own untouched.
    const config = ['core.hooksPath=/dev/null', 'core.sparseCheckout=false', 'core.bare=false']
    gitOut(
      root,
      [...config.flatMap(c => ['-c', c]), `--work-tree=${tree}`, 'checkout', baseRef, '--', 'src'],
      { ...process.env, GIT_INDEX_FILE: join(scratch, 'index') },
    )
    const has = (file: string): boolean => existsSync(join(tree, file))
    const parser = createUnwiredParser(tree)
    const depsOf = new Map<string, ReadonlySet<string>>()
    const imports = (from: string, to: string): boolean => {
      let deps = depsOf.get(from)
      if (!deps) depsOf.set(from, (deps = parser.parse(from, false, false).runtimeDeps))
      return deps.has(to)
    }
    const onBase = (file: string): string[] =>
      has(file) ? [file] : resolveHistoricalSources(file, ledger).filter(has)
    const closes = (cycle: string): boolean => {
      const [first = [], ...rest] = cycleNodes(cycle).map(onBase)
      return first.some(start => {
        let reached = [start]
        for (const step of rest) reached = step.filter(to => reached.some(f => imports(f, to)))
        return reached.some(from => imports(from, start))
      })
    }
    const found = addedCycles.filter(c => closes(c) || closes(canonicalizeCycle(c, ledger)))
    parser.finish()
    return found
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
