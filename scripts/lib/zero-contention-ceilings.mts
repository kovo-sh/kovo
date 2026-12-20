/**
 * Shrink-only ceilings of the zero-contention registry ratchet (Golden Architecture Law #8), and their `--base` diff
 * (`scripts/check-zero-contention-registries.ts` is the one reader).
 *
 * Two literal tables hold every ceiling:
 *   - `ZERO_CONTENTION_REGISTRIES` (`scripts/check-zero-contention-registries.ts`): one object literal per registry with
 *     a literal `id`, `kind` and `ceiling`;
 *   - `ROUTE_BRANCH_DEBT` (here): one `[file, kind, ceiling]` tuple per file that still branches on a route identity
 *     (`zero-contention-tree-scan.mts`); every other file's ceiling is its implicit one (0, or one self-identity guard
 *     in a per-sub-route variant module).
 * Both tables are parsed with the TypeScript parser, from the working tree (every element must be a literal entry, so
 * a later base can always be diffed) and from `git show <base>:<file>`. Against the base a ceiling may only go down:
 * raising one, or dropping a registry entry, fails closed; dropping a branch-debt tuple tightens it to the implicit
 * ceiling and passes, while adding a branch-debt tuple absent at the base (a file's implicit ceiling raised to N, or a
 * file re-keyed under another kind) fails closed: the debt table admits zero new tuples. An unresolvable base fails closed; a base without a table is its bootstrap landing; base entries
 * that are not literal (a pre-literal base) are listed as not diffed.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import type { RouteBranchKind } from './zero-contention-tree-scan.mts'

/** One file's frozen route-identity branch count: `[repo-relative file, kind, ceiling]`. */
type RouteBranchDebt = readonly [file: string, kind: RouteBranchKind, ceiling: number]

/**
 * Route-identity branch debt, shrink-only: the exact count of each file when the ratchet landed. Move a route's
 * behavior onto its own route row (`oracles/<canonical>.route.ts`) or per-item module, then lower (or drop) its tuple.
 */
export const ROUTE_BRANCH_DEBT: readonly RouteBranchDebt[] = [
  ['src/server/engine/coding-swarm/seam-host-receipt.ts', 'canonical_literal_branch', 2],
  ['src/server/kernel/causal/adapters/causal-request-sealer.ts', 'switch_case_arms', 5],
  ['src/server/kernel/oracles/protocol-state.ts', 'switch_case_arms', 2],
  ['src/server/kernel/support/oracle-availability.ts', 'switch_case_arms', 16],
  ['src/server/terminal-oracle-registry.ts', 'switch_case_arms', 2],
  ['src/server/verify/adjudicator/v11-claim-adjudicator.ts', 'switch_case_arms', 2],
  ['src/server/verify/coding-prove/auto-armer/csrf-surface.ts', 'switch_case_arms', 2],
  ['src/server/verify/coding-prove/auto-armer/preflight.ts', 'switch_case_arms', 2],
  ['src/server/verify/coding-prove/kovo-sdk-dts.ts', 'canonical_literal_branch', 1],
  [
    'src/server/verify/coding-prove/oracles/missing-authentication.settle.ts',
    'canonical_literal_branch',
    2,
  ],
  ['src/server/verify/coding-prove/prove-arm-plan.ts', 'canonical_literal_branch', 3],
  ['src/server/verify/coding-prove/prove-auth-contract-arms.ts', 'canonical_literal_branch', 1],
  ['src/server/verify/coding-prove/prove-authz-peer-retarget.ts', 'canonical_literal_branch', 1],
  ['src/server/verify/coding-prove/prove-control-replay.ts', 'switch_case_arms', 2],
  [
    'src/server/verify/coding-prove/prove-cross-site-redeemed-tokens.ts',
    'canonical_literal_branch',
    1,
  ],
  ['src/server/verify/coding-prove/prove-cross-site-settlement.ts', 'canonical_literal_branch', 5],
  ['src/server/verify/coding-prove/prove-host.ts', 'canonical_literal_branch', 2],
  ['src/server/verify/coding-prove/prove-pre-probe-arms.ts', 'switch_case_arms', 2],
  ['src/server/verify/coding-prove/prove-protocol-session-lifecycle.ts', 'switch_case_arms', 2],
  [
    'src/server/verify/coding-prove/prove-protocol-state-contracts.ts',
    'canonical_literal_branch',
    4,
  ],
  ['src/server/verify/coding-prove/prove-rate-limit-probe.ts', 'canonical_literal_branch', 3],
  ['src/server/verify/coding-prove/prove-rejection-detail.ts', 'switch_case_arms', 2],
  ['src/server/verify/coding-prove/prove-script-preflight.ts', 'canonical_literal_branch', 2],
  ['src/server/verify/coding-prove/prove-single-hop.ts', 'canonical_literal_branch', 2],
  ['src/server/verify/inline/non-authz-dispatch.ts', 'switch_case_arms', 6],
  ['src/server/verify/replay/composite-grant-helpers.ts', 'canonical_literal_branch', 1],
  ['src/server/verify/replay/kis-causal-capsule.ts', 'switch_case_arms', 17],
]

/** A literal ceiling table: where it lives and its declared name. */
interface CeilingTable {
  readonly file: string
  readonly name: string
}

const REGISTRY_TABLE: CeilingTable = {
  file: 'scripts/check-zero-contention-registries.ts',
  name: 'ZERO_CONTENTION_REGISTRIES',
}
const BRANCH_DEBT_TABLE: CeilingTable = {
  file: 'scripts/lib/zero-contention-ceilings.mts',
  name: 'ROUTE_BRANCH_DEBT',
}

interface CeilingEntry {
  /** A registry's `id`, or a branch-debt tuple's `<kind>:<file>`. */
  readonly key: string
  readonly ceiling: number
  /** Dropping a branch-debt tuple tightens it to its implicit ceiling; dropping a registry loosens the ratchet. */
  readonly droppable: boolean
}

type TableParse =
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'parsed'
      readonly entries: readonly CeilingEntry[]
      /** Elements that are not a literal entry (a spread, a call, a computed ceiling): 1-based element indexes. */
      readonly opaque: readonly number[]
    }

function literalOf(e: ts.Expression | undefined): string | number | null {
  if (e === undefined) return null
  if (ts.isStringLiteralLike(e)) return e.text
  return ts.isNumericLiteral(e) ? Number(e.text) : null
}

function entryOf(el: ts.Expression): CeilingEntry | null {
  if (ts.isArrayLiteralExpression(el)) {
    const [file, kind, ceiling] = el.elements.map(literalOf)
    if (el.elements.length !== 3 || typeof file !== 'string' || typeof kind !== 'string')
      return null
    return typeof ceiling === 'number' ? { key: `${kind}:${file}`, ceiling, droppable: true } : null
  }
  if (!ts.isObjectLiteralExpression(el)) return null
  const prop = (name: string): ts.Expression | undefined =>
    el.properties.find(
      (p): p is ts.PropertyAssignment =>
        ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === name,
    )?.initializer
  const id = literalOf(prop('id'))
  const ceiling = literalOf(prop('ceiling'))
  return typeof id === 'string' && typeof ceiling === 'number'
    ? { key: id, ceiling, droppable: false }
    : null
}

/** Parse one ceiling table out of a file's text (`absent` when the file has no such declaration). */
function parseCeilingTable(text: string, table: CeilingTable): TableParse {
  const sf = ts.createSourceFile(table.file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let decl: ts.VariableDeclaration | undefined
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === table.name)
      decl = n
    else n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  if (decl === undefined) return { kind: 'absent' }
  const init = decl.initializer === undefined ? undefined : unwrapExpression(decl.initializer)
  if (!init || !ts.isArrayLiteralExpression(init))
    return { kind: 'parsed', entries: [], opaque: [0] }
  const entries: CeilingEntry[] = []
  const opaque: number[] = []
  init.elements.forEach((el, i) => {
    const entry = entryOf(el)
    if (entry === null) opaque.push(i + 1)
    else entries.push(entry)
  })
  return { kind: 'parsed', entries, opaque }
}

export function git(
  root: string,
  args: readonly string[],
): { ok: boolean; stdout: string; stderr: string } {
  const res = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
  const stderr = res.error ? res.error.message : res.stderr.trim()
  return { ok: res.status === 0, stdout: res.stdout ?? '', stderr }
}

type CeilingDiff =
  | { readonly kind: 'invalid_tree'; readonly errors: readonly string[] }
  | { readonly kind: 'no_base' }
  | {
      readonly kind: 'diffed'
      readonly base: string
      /** Tables absent at the base (their bootstrap landing). */
      readonly bootstrapped: readonly string[]
      /** Base entries that are not literal (a pre-literal base table), never diffed. */
      readonly undiffed: readonly string[]
      /** Raised or dropped ceilings; empty = shrink-only. */
      readonly errors: readonly string[]
    }
  | { readonly kind: 'unresolvable'; readonly base: string; readonly error: string }

/**
 * Diff both ceiling tables of the checker's own tree (`selfRoot`) against `base` in `root`. The working-tree tables
 * must be fully literal (`invalid_tree` otherwise) so every later base stays diffable.
 */
export function diffCeilingsAgainstBase(
  selfRoot: string,
  root: string,
  base: string | null,
): CeilingDiff {
  const tables = [REGISTRY_TABLE, BRANCH_DEBT_TABLE]
  const current = new Map<string, Map<string, CeilingEntry>>()
  const treeErrors: string[] = []
  for (const table of tables) {
    const path = join(selfRoot, table.file)
    const parsed = existsSync(path)
      ? parseCeilingTable(readFileSync(path, 'utf8'), table)
      : ({ kind: 'absent' } as const)
    if (parsed.kind === 'absent')
      treeErrors.push(`${table.file}: \`${table.name}\` is not declared`)
    else if (parsed.opaque.length > 0)
      treeErrors.push(
        `${table.file}: \`${table.name}\` element(s) ${parsed.opaque.join(', ')} are not literal entries ` +
          '(a literal `id` / `kind` / `ceiling`, or a `[file, kind, ceiling]` tuple); inline them so --base can diff them',
      )
    else current.set(table.name, new Map(parsed.entries.map(e => [e.key, e])))
  }
  if (treeErrors.length > 0) return { kind: 'invalid_tree', errors: treeErrors }
  if (base === null) return { kind: 'no_base' }
  const commit = git(root, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`])
  if (!commit.ok)
    return {
      kind: 'unresolvable',
      base,
      error: `cannot resolve base ${base}: ${commit.stderr || 'unknown ref'}`,
    }
  const bootstrapped: string[] = []
  const undiffed: string[] = []
  const errors: string[] = []
  for (const table of tables) {
    const listed = git(root, ['ls-tree', '--name-only', base, '--', table.file])
    if (!listed.ok)
      return { kind: 'unresolvable', base, error: `git ls-tree ${base}: ${listed.stderr}` }
    if (listed.stdout.trim() === '') {
      bootstrapped.push(table.name)
      continue
    }
    const shown = git(root, ['show', `${base}:./${table.file}`])
    if (!shown.ok) return { kind: 'unresolvable', base, error: `git show ${base}: ${shown.stderr}` }
    const parsed = parseCeilingTable(shown.stdout, table)
    if (parsed.kind === 'absent') {
      bootstrapped.push(table.name)
      continue
    }
    for (const i of parsed.opaque) undiffed.push(`${table.name}[${i}]`)
    const now = current.get(table.name)
    if (now === undefined) throw new Error(`unparsed working-tree table ${table.name}`)
    const atBase = new Set(parsed.entries.map(e => e.key))
    for (const after of now.values()) {
      if (after.droppable && !atBase.has(after.key))
        errors.push(
          `${table.name}: new debt tuple ${after.key} (ceiling ${after.ceiling}) is absent at ${base}; ` +
            'the debt table admits zero new tuples (move the behavior onto its per-item row / module instead)',
        )
    }
    for (const before of parsed.entries) {
      const after = now.get(before.key)
      if (after === undefined) {
        if (!before.droppable)
          errors.push(
            `${table.name}: registry ${before.key} (ceiling ${before.ceiling} at ${base}) was dropped; ` +
              'a zero-contention ratchet is shrink-only',
          )
      } else if (after.ceiling > before.ceiling) {
        errors.push(
          `${table.name}: ${before.key} ceiling raised ${before.ceiling} -> ${after.ceiling} vs ${base}; ` +
            'ceilings are shrink-only (move the behavior onto its per-item row / module instead)',
        )
      }
    }
  }
  return { kind: 'diffed', base, bootstrapped, undiffed, errors }
}

export function ceilingDiffOk(d: CeilingDiff): boolean {
  return d.kind === 'no_base' || (d.kind === 'diffed' && d.errors.length === 0)
}

export function formatCeilingDiff(d: CeilingDiff): string[] {
  switch (d.kind) {
    case 'invalid_tree':
      return d.errors.map(e => `  FAIL ceilings ${e}`)
    case 'no_base':
      return ['  ok   ceilings shrink-only diff skipped (no --base / KOVO_GATE_BASE_REF)']
    case 'unresolvable':
      return [`  FAIL ceilings diff FAILED: ${d.error}`]
    case 'diffed': {
      const notes = [
        ...(d.bootstrapped.length > 0 ? [`bootstrapped ${d.bootstrapped.join(', ')}`] : []),
        ...(d.undiffed.length > 0
          ? [`not diffed (pre-literal base) ${d.undiffed.join(', ')}`]
          : []),
      ]
      const head =
        `  ${d.errors.length === 0 ? 'ok  ' : 'FAIL'} ceilings ` +
        `${d.errors.length === 0 ? 'shrink-only' : 'LOOSENED'} vs ${d.base}` +
        (notes.length > 0 ? ` (${notes.join('; ')})` : '')
      return [head, ...d.errors.map(e => `  FAIL ${e}`)]
    }
    default: {
      const never: never = d
      throw new Error(`unhandled ceiling diff ${JSON.stringify(never)}`)
    }
  }
}
