/**
 * Does a gate check script read the base ref? (gate-memo.mts `staticMemoCheck` scope: `base` keeps the base commit
 * in the memo key, `tree` drops it.)
 *
 * The gate hands every check the base three ways: a `--base <ref>` argv (the caller sees it), the
 * `KOVO_GATE_BASE_REF` / `KOVO_CONTRACT_BASE` / `KOVO_MERGE_STREAM_BASE` environment (baseline ratchets,
 * ratchet-base-compare.ts), or a `git merge-base` against a ref. This module answers for the latter two over the
 * script's whole local import closure (relative `import` / `export ... from` / `import()` specifiers), read from the
 * checkout being gated.
 *
 * Fail closed: an unreadable script or an unresolvable relative import counts as a base read (the key keeps the
 * base), never as tree-only.
 */
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

/** The environment keys through which the gate hands a check its base ref. */
export const BASE_REF_ENV_KEYS = [
  'KOVO_GATE_BASE_REF',
  'KOVO_CONTRACT_BASE',
  'KOVO_MERGE_STREAM_BASE',
] as const
/** Source tokens through which a check can observe the base ref. */
const BASE_TOKENS = [...BASE_REF_ENV_KEYS, 'merge-base'] as const
/** Static and dynamic relative module specifiers (`from './x.mts'`, `import('../y.ts')`). */
const RELATIVE_SPECIFIER_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"](\.{1,2}\/[^'"]+)['"]/g

/** Per-checkout memo of each file's answer (one gate run asks about ~60 scripts sharing most of their closure). */
const answers = new Map<string, boolean>()

/** True when `script` (repo-relative) or any module it imports locally can read the base ref. */
export function checkReadsBase(root: string, script: string): boolean {
  const seen = new Set<string>()
  const stack = [resolve(root, script)]
  while (stack.length) {
    const file = stack.pop()!
    if (seen.has(file)) continue
    seen.add(file)
    const known = answers.get(file)
    if (known === true) return true
    if (known === false) continue
    let text: string
    try {
      text = readFileSync(file, 'utf8')
    } catch {
      return true // unreadable / unresolvable module: fail closed
    }
    if (BASE_TOKENS.some(t => text.includes(t))) {
      answers.set(file, true)
      return true
    }
    for (const m of text.matchAll(RELATIVE_SPECIFIER_RE)) stack.push(join(dirname(file), m[1]!))
  }
  // Every file of a fully-walked closure is base-free.
  for (const file of seen) answers.set(file, false)
  return false
}
