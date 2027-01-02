/**
 * The gate base of the Bitter-Lesson heuristic counts (`scripts/check-bl-heuristic-ratchet.mts`,
 * `scripts/bitter-lesson-factory.mts`): the scan root in the gate's base tree (`scripts/lib/gate-base-tree.mts`, which
 * names the base commit and every `no_base` case), scanned with the running checkout's scanner.
 *
 * A base file whose bytes equal the current file at the same path reuses its scan, so only changed files are parsed again.
 */
import { type BlFileScan, type BlSource, isBlScannedPath, scanBlSources } from './bl-audit-debt.mts'
import { type BaseTree, loadBaseTree } from './gate-base-tree.mts'

export interface BlBase extends Pick<BaseTree, 'commit' | 'why'> {
  readonly files: readonly BlFileScan[]
}
export type BlBaseLoad =
  | { readonly kind: 'ok'; readonly base: BlBase }
  | { readonly kind: 'no_base'; readonly reason: string }

/** The scan of `rootLabel` (relative to `cwd`) at the gate base; `scanned` is the current scan of `sources`. */
export function loadBlBase(o: {
  readonly cwd: string
  readonly rootLabel: string
  readonly sources: readonly BlSource[]
  readonly scanned: readonly BlFileScan[]
  readonly env: Readonly<Record<string, string | undefined>>
}): BlBaseLoad {
  const texts = new Map(o.sources.map(s => [s.file, s.text]))
  const loaded = loadBaseTree({
    ...{ cwd: o.cwd, dir: o.rootLabel, env: o.env, keep: isBlScannedPath },
    now: file => texts.get(file) ?? null,
  })
  if (loaded.kind === 'no_base') return loaded
  const { commit, why, paths, old } = loaded.base
  const same = o.scanned.filter(f => paths.has(f.file) && !old.has(f.file))
  const changed = scanBlSources([...old].map(([file, text]) => ({ file, text })))
  return { kind: 'ok', base: { commit, why, files: [...same, ...changed] } }
}
