#!/usr/bin/env node
/**
 * Zero-contention registry ratchet (Golden Architecture Law #8; hermetic, read-only, AST-only, <2s).
 *
 * Monolithic hand-edited registries serialize every parallel lane on one hot file. Retired hubs are pinned absent:
 *   - `TENANCY_PINS` / `INTRA_RBAC_PINS` in `tests/kernel-parity-pin.test.ts` (`absent_anchor`, ceiling 0): every
 *     tenancy / intra-tenant RBAC corpus case embeds a typed `tenancyPin` / `intraRbacPin` block in its own
 *     `tests/parity/corpus/<id>.json` (validated by `tests/helpers/parity-{tenancy,intra-rbac}-pin.ts`).
 *   - the retired `settlementArms` auto-armer dispatch table of `src/server/verify/coding-prove/prove-host-settlement.ts`
 *     (`absent_anchor`, ceiling 0): every settlement kind is a generated flat route settlement
 *     (`oracles/<kind>.settle.ts`), a new oracle family its own per-oracle module (`oracles/<id>/{spec,settle}.ts`);
 *     re-declaring the anchor fails.
 *
 * Retired anchors are searched across the WHOLE tree (`src/`, `tests/`, `scripts/`, `worker/`), case- and
 * underscore-insensitively by name containment (`zero-contention-tree-scan.mts`), so moving a hub to another file or
 * renaming it (`SETTLEMENT_ARMS`, `settlementArmsTable`) still fails closed; `file` names the hub's retired home.
 *
 * Route-identity branch ratchets (`switch_case_arms`, `canonical_literal_branch`; `zero-contention-tree-scan.mts`): a
 * `switch` arm or `===` / `!==` branch on WHICH route / settlement kind a round is serializes every oracle lane on one
 * file; a route's behavior lives on its own row (`oracles/<canonical>.route.ts`, e.g. `isolation` / `nonAuthz`). Each
 * file under `src/` is held at its frozen `ROUTE_BRANCH_DEBT` count (`scripts/lib/zero-contention-ceilings.mts`), every
 * other file at 0 (one self-identity guard in a per-sub-route `oracles/**\/*.variant.ts`).
 *
 * Ceilings are shrink-only against `--base <ref>` too (`zero-contention-ceilings.mts`): both literal ceiling tables are
 * parsed at the base; raising a ceiling or dropping a registry fails closed, and every table entry must stay literal.
 *
 * NO-SCRIPT-BLOAT allowlists are frozen shrink-only too (array literals): the standalone `scripts/check-*` set, the
 * `scripts/*-baseline.json` set, the `ts.createProgram` TypeChecker bedrock and the pinned AST debt in
 * `scripts/static-invariants/no-script-bloat.mts`, and the spawn-ceiling debt in
 * `scripts/lib/static-check-spawn-meter.mts`: a new check is a static-invariants plugin, never a new list entry.
 *
 * Entries are counted structurally with the TypeScript parser: object-literal properties, plus the array elements
 * of an `...Object.fromEntries([ids].map(...))` spread; array-literal elements for an `array_literal_elements`
 * registry; tree-wide declarations of the anchor for an `absent_anchor` registry (ceiling 0: a retired hub stays
 * deleted). Any other entry shape fails closed (it cannot be counted).
 * Shrinking below a ceiling passes and prints a hint to lower the ceiling in the same diff.
 *
 * Legacy-oracle freeze (`scripts/legacy-oracle-freeze.json`): legacy oracle files superseded by a C95 causal
 * replacement are frozen at their non-blank line count. Each listed file must be deleted (retired) or stay at/below
 * `maxLines`; any net growth fails closed (bug fixes must be line-neutral or shrinking; new behavior goes on the
 * replacement). The manifest itself is shrink-only against `--base <ref>` (default `$KOVO_GATE_BASE_REF`): raising a
 * `maxLines` or dropping an entry whose file still exists fails; an unresolvable base fails closed; a base without the
 * manifest is the bootstrap landing. Every run prints the remaining frozen files and total legacy LOC.
 *
 * Generated per-item indexes (`scripts/lib/zero-contention-kinds.mts`): every zero-contention kind's generated outputs
 * (e.g. the per-oracle module index) must be byte-fresh against its generator; drift or an invalid discovery fails.
 *
 * TP scenario registry (`scripts/check-tp-scenarios.ts`, C103): `tests/parity/tp-scenarios/*.json` is the one per-item
 * true-positive registry (layout, closed grammar, neutral substrates, never-drop `active` floor vs `--base`).
 *
 * Exit 0 at/below every ceiling, 1 over a ceiling, on an uncountable shape, or when a file cannot be read.
 *   node scripts/check-zero-contention-registries.ts [--root <repo dir>] [--base <git ref>] [--json]
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { checkTpScenarios } from './check-tp-scenarios.ts'
import {
  ceilingDiffOk,
  diffCeilingsAgainstBase,
  formatCeilingDiff,
  git,
  ROUTE_BRANCH_DEBT,
} from './lib/zero-contention-ceilings.mts'
import {
  implicitBranchCeiling,
  ROUTE_BRANCH_KINDS,
  scanZeroContentionTree,
  type RouteBranchKind,
  type TreeScan,
} from './lib/zero-contention-tree-scan.mts'
import { checkZeroContentionKinds } from './lib/zero-contention-kind-check.mts'
import { formatZeroContentionKind, zeroContentionKindOk } from './lib/zero-contention-kinds.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

type AnchoredKind = 'object_literal_entries' | 'array_literal_elements' | 'absent_anchor'
type RegistryKind = AnchoredKind | RouteBranchKind

type RegistrySpec =
  | {
      readonly id: string
      readonly file: string
      readonly kind: AnchoredKind
      /** Variable name of the object literal (entries), array literal (elements) or retired hub (`absent_anchor`). */
      readonly anchor: string
      /** Committed shrink-only ceiling: the exact count on main when the ratchet landed. */
      readonly ceiling: number
      readonly remediation: string
    }
  | {
      readonly id: string
      readonly file: string
      /** A route-identity branch ratchet over `file` (`ROUTE_BRANCH_DEBT`, or the implicit ceiling of a new file). */
      readonly kind: RouteBranchKind
      readonly ceiling: number
      readonly remediation: string
    }

/** The parity pin harness whose retired per-case pin tables stay deleted. */
const PARITY_PIN_TEST = 'tests/kernel-parity-pin.test.ts'
/** The NO-SCRIPT-BLOAT plugin whose allowlists are frozen shrink-only. */
const NO_SCRIPT_BLOAT = 'scripts/static-invariants/no-script-bloat.mts'
const ROUTE_BRANCH_REMEDIATION =
  'declare the route behavior on its own row (oracles/<canonical>.route.ts, e.g. `isolation` / `nonAuthz`) or its ' +
  'per-item module instead of branching on a route canonical / settlement kind'

const ZERO_CONTENTION_REGISTRIES: readonly RegistrySpec[] = [
  {
    id: 'tenancy-pins',
    file: PARITY_PIN_TEST,
    // Every tenancy parity case embeds its typed `tenancyPin` block in its own corpus JSON; the table is retired.
    kind: 'absent_anchor',
    anchor: 'TENANCY_PINS',
    ceiling: 0,
    remediation:
      'embed a typed `tenancyPin` block in tests/parity/corpus/<id>.json instead of a TENANCY_PINS table',
  },
  {
    id: 'intra-rbac-pins',
    file: PARITY_PIN_TEST,
    // Every intra-tenant RBAC parity case embeds its typed `intraRbacPin` block in its own corpus JSON.
    kind: 'absent_anchor',
    anchor: 'INTRA_RBAC_PINS',
    ceiling: 0,
    remediation:
      'embed a typed `intraRbacPin` block in tests/parity/corpus/<id>.json instead of an INTRA_RBAC_PINS table',
  },
  {
    id: 'prove-host-settlement-arms',
    file: 'src/server/verify/coding-prove/prove-host-settlement.ts',
    // ASJ-H2d: every settlement kind settles through its generated flat route settlement; the arm table is retired.
    kind: 'absent_anchor',
    anchor: 'settlementArms',
    ceiling: 0,
    remediation:
      'add a flat route settlement (src/server/verify/coding-prove/oracles/<kind>.settle.ts, a sub-route as its ' +
      '<name>.variant.ts) or a per-oracle module (oracles/<id>/{spec,settle}.ts), then ' +
      '`node scripts/gen-oracle-module-index.mts --write`, instead of a prove-host arm table',
  },
  // NO-SCRIPT-BLOAT shrink-only allowlists (each ceiling: the exact count when the lock landed).
  {
    id: 'standalone-check-scripts',
    file: NO_SCRIPT_BLOAT,
    kind: 'array_literal_elements',
    anchor: 'STANDALONE_CHECK_SCRIPTS',
    ceiling: 69,
    remediation:
      'add a small plugin rule in scripts/static-invariants/*.mts instead of a new standalone scripts/check-* script',
  },
  {
    id: 'baseline-jsons',
    file: NO_SCRIPT_BLOAT,
    kind: 'array_literal_elements',
    anchor: 'BASELINE_JSONS',
    ceiling: 25,
    remediation:
      'pin the ratchet structurally (per-item fixtures or a static-invariants plugin) instead of a new *-baseline.json',
  },
  {
    id: 'typechecker-bedrock',
    file: NO_SCRIPT_BLOAT,
    kind: 'array_literal_elements',
    anchor: 'TYPECHECKER_BEDROCK',
    ceiling: 4,
    remediation:
      'reuse the shared per-tree program (StaticCheckContext.programs) instead of a new ts.createProgram',
  },
  {
    id: 'script-ast-debt',
    file: NO_SCRIPT_BLOAT,
    kind: 'array_literal_elements',
    anchor: 'AST_DEBT',
    ceiling: 4,
    remediation:
      'batch the spawn / precompile the RegExp / read ctx instead of pinning new AST debt',
  },
  {
    id: 'findings-cache-debt',
    file: 'scripts/static-invariants/static-check-findings-cache.mts',
    kind: 'array_literal_elements',
    anchor: 'FINDINGS_CACHE_DEBT',
    ceiling: 32,
    remediation:
      'route the per-file scan through the findings cache (StaticCheckContext.findings) instead of pinning new debt',
  },
  {
    id: 'spawn-ceiling-debt',
    file: 'scripts/lib/static-check-spawn-meter.mts',
    kind: 'array_literal_elements',
    anchor: 'SPAWN_CEILING_DEBT',
    ceiling: 9,
    remediation:
      'batch per-commit / per-file child processes into one call instead of exempting the check',
  },
]

type RegistryReport =
  | {
      readonly id: string
      readonly kind: RegistryKind
      readonly file: string
      readonly status: 'ok'
      readonly count: number
      readonly ceiling: number
    }
  | {
      readonly id: string
      readonly kind: RegistryKind
      readonly file: string
      readonly status: 'over_ceiling'
      readonly count: number
      readonly ceiling: number
      readonly error: string
    }
  | {
      readonly id: string
      readonly kind: RegistryKind
      readonly file: string
      readonly status: 'uncountable'
      readonly ceiling: number
      readonly error: string
    }

type CountOutcome =
  | { readonly kind: 'counted'; readonly count: number }
  | { readonly kind: 'uncountable'; readonly error: string }

function findNode<T extends ts.Node>(sf: ts.SourceFile, match: (n: ts.Node) => n is T): T[] {
  const out: T[] = []
  const visit = (n: ts.Node): void => {
    if (match(n)) out.push(n)
    n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  return out
}

/** `...Object.fromEntries([ 'a', 'b' ].map(...))` → 2; any other spread shape is uncountable. */
function fromEntriesSpreadIds(spread: ts.SpreadAssignment): number | null {
  const call = spread.expression
  if (!ts.isCallExpression(call) || call.arguments.length !== 1) return null
  if (
    !ts.isPropertyAccessExpression(call.expression) ||
    call.expression.getText() !== 'Object.fromEntries'
  )
    return null
  const mapped = call.arguments[0]!
  if (!ts.isCallExpression(mapped) || !ts.isPropertyAccessExpression(mapped.expression)) return null
  if (
    mapped.expression.name.text !== 'map' ||
    !ts.isArrayLiteralExpression(mapped.expression.expression)
  )
    return null
  const ids = mapped.expression.expression.elements
  return ids.every(e => ts.isStringLiteralLike(e)) ? ids.length : null
}

function countObjectLiteralEntries(sf: ts.SourceFile, name: string): CountOutcome {
  const decls = findNode(sf, ts.isVariableDeclaration).filter(
    d => ts.isIdentifier(d.name) && d.name.text === name,
  )
  if (decls.length !== 1)
    return {
      kind: 'uncountable',
      error: `expected exactly one \`${name}\` declaration, found ${decls.length}`,
    }
  const init = decls[0]!.initializer
  if (!init || !ts.isObjectLiteralExpression(init))
    return { kind: 'uncountable', error: `\`${name}\` is not initialized by an object literal` }
  let count = 0
  for (const prop of init.properties) {
    if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) count += 1
    else if (ts.isSpreadAssignment(prop)) {
      const ids = fromEntriesSpreadIds(prop)
      if (ids === null) {
        const { line } = sf.getLineAndCharacterOfPosition(prop.getStart(sf))
        return {
          kind: 'uncountable',
          error: `line ${line + 1}: spread entry is not \`...Object.fromEntries([<string ids>].map(...))\``,
        }
      }
      count += ids
    } else {
      const { line } = sf.getLineAndCharacterOfPosition(prop.getStart(sf))
      return {
        kind: 'uncountable',
        error: `line ${line + 1}: unsupported \`${name}\` member kind ${ts.SyntaxKind[prop.kind]}`,
      }
    }
  }
  return { kind: 'counted', count }
}

function countArrayLiteralElements(sf: ts.SourceFile, name: string): CountOutcome {
  const decls = findNode(sf, ts.isVariableDeclaration).filter(
    d => ts.isIdentifier(d.name) && d.name.text === name,
  )
  if (decls.length !== 1)
    return {
      kind: 'uncountable',
      error: `expected exactly one \`${name}\` declaration, found ${decls.length}`,
    }
  const init = decls[0]!.initializer
  if (!init || !ts.isArrayLiteralExpression(init))
    return { kind: 'uncountable', error: `\`${name}\` is not initialized by an array literal` }
  const spread = init.elements.find(e => ts.isSpreadElement(e) || ts.isOmittedExpression(e))
  if (spread) {
    const { line } = sf.getLineAndCharacterOfPosition(spread.getStart(sf))
    return {
      kind: 'uncountable',
      error: `line ${line + 1}: \`${name}\` element is a spread or hole`,
    }
  }
  return { kind: 'counted', count: init.elements.length }
}

/** Route-identity branch specs: every `ROUTE_BRANCH_DEBT` tuple at its frozen ceiling. */
function routeBranchSpecs(): RegistrySpec[] {
  return ROUTE_BRANCH_DEBT.map(([file, kind, ceiling]) => ({
    id: `${kind}:${file}`,
    file,
    kind,
    ceiling,
    remediation: ROUTE_BRANCH_REMEDIATION,
  }))
}

const isBranchKind = (k: RegistryKind): k is RouteBranchKind =>
  (ROUTE_BRANCH_KINDS as readonly string[]).includes(k)

/** Count one registry: anchored kinds parse their file; anchors and branches read the one tree scan. */
function countRegistry(root: string, spec: RegistrySpec, scan: TreeScan): CountOutcome {
  if (scan.kind === 'invalid') return { kind: 'uncountable', error: scan.error }
  if (isBranchKind(spec.kind)) {
    const kind = spec.kind
    const sites = (scan.branches.get(spec.file) ?? []).filter(s => s.kind === kind)
    return { kind: 'counted', count: sites.length }
  }
  if (spec.kind === 'absent_anchor')
    return { kind: 'counted', count: scan.anchors.get(spec.anchor)?.length ?? 0 }
  let text: string
  try {
    text = readFileSync(join(root, spec.file), 'utf8')
  } catch (err) {
    return {
      kind: 'uncountable',
      error: `cannot read ${spec.file}: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  const sf = ts.createSourceFile(spec.file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  switch (spec.kind) {
    case 'object_literal_entries':
      return countObjectLiteralEntries(sf, spec.anchor)
    case 'array_literal_elements':
      return countArrayLiteralElements(sf, spec.anchor)
    default: {
      const never: never = spec.kind
      throw new Error(`unhandled registry kind ${String(never)}`)
    }
  }
}

function overCeilingError(spec: RegistrySpec, count: number, scan: TreeScan): string {
  if (scan.kind === 'invalid') return scan.error
  if (spec.kind === 'absent_anchor') {
    const where = (scan.anchors.get(spec.anchor) ?? []).map(s => `${s.file}:${s.line} ${s.name}`)
    return (
      `the retired hub \`${spec.anchor}\` is declared again (${count}x: ${where.join(', ')}); ` +
      spec.remediation
    )
  }
  if (isBranchKind(spec.kind)) {
    const kind = spec.kind
    const sites = (scan.branches.get(spec.file) ?? []).filter(s => s.kind === kind)
    return (
      `${spec.file}: ${count} ${kind} route-identity branch(es), over the shrink-only ceiling of ${spec.ceiling} ` +
      `(${sites.map(s => `:${s.line} ${s.text}`).join('; ')}); ${spec.remediation}`
    )
  }
  if (spec.kind !== 'object_literal_entries' && spec.kind !== 'array_literal_elements')
    throw new Error(`unhandled registry kind ${spec.kind}`)
  return (
    `${spec.file}: ${spec.anchor} has ${count} entries, over the shrink-only ceiling of ` +
    `${spec.ceiling}; ${spec.remediation}`
  )
}

/** Every scanned file with route-identity branches no `ROUTE_BRANCH_DEBT` tuple pins (held at its implicit ceiling). */
function unpinnedBranchSpecs(scan: TreeScan, pinned: readonly RegistrySpec[]): RegistrySpec[] {
  if (scan.kind === 'invalid') return []
  const keys = new Set(pinned.map(s => `${s.kind}:${s.file}`))
  const out: RegistrySpec[] = []
  for (const [file, sites] of scan.branches)
    for (const kind of ROUTE_BRANCH_KINDS) {
      const count = sites.filter(s => s.kind === kind).length
      if (count > implicitBranchCeiling(file, kind) && !keys.has(`${kind}:${file}`))
        out.push({
          id: `${kind}:${file}`,
          file,
          kind,
          ceiling: implicitBranchCeiling(file, kind),
          remediation: ROUTE_BRANCH_REMEDIATION,
        })
    }
  return out
}

/** Count every registry under `root` against its ceiling. Never throws on a missing/unparseable file. */
function checkZeroContentionRegistries(
  root: string = REPO_ROOT,
  specs: readonly RegistrySpec[] = [...ZERO_CONTENTION_REGISTRIES, ...routeBranchSpecs()],
): RegistryReport[] {
  const anchors = specs.flatMap(s => (s.kind === 'absent_anchor' ? [s.anchor] : []))
  const scan = scanZeroContentionTree(root, anchors)
  return [...specs, ...unpinnedBranchSpecs(scan, specs)].map((spec): RegistryReport => {
    const base = { id: spec.id, kind: spec.kind, file: spec.file, ceiling: spec.ceiling }
    const outcome = countRegistry(root, spec, scan)
    if (outcome.kind === 'uncountable')
      return { ...base, status: 'uncountable', error: `${spec.file}: ${outcome.error}` }
    if (outcome.count <= spec.ceiling) return { ...base, status: 'ok', count: outcome.count }
    return {
      ...base,
      status: 'over_ceiling',
      count: outcome.count,
      error: overCeilingError(spec, outcome.count, scan),
    }
  })
}

const LEGACY_FREEZE_MANIFEST = 'scripts/legacy-oracle-freeze.json'
const LEGACY_FREEZE_ENTRY_KEYS = ['file', 'maxLines', 'replacement', 'sunsetTicket'] as const

interface LegacyFreezeEntry {
  readonly file: string
  /** Shrink-only non-blank line ceiling: the exact count when the file was frozen. */
  readonly maxLines: number
  readonly replacement: string
  readonly sunsetTicket: string
}

type ManifestParse =
  | { readonly kind: 'parsed'; readonly entries: readonly LegacyFreezeEntry[] }
  | { readonly kind: 'invalid'; readonly error: string }

type LegacyFileReport =
  | { readonly file: string; readonly status: 'retired'; readonly maxLines: number }
  | {
      readonly file: string
      readonly status: 'frozen'
      readonly lines: number
      readonly maxLines: number
    }
  | {
      readonly file: string
      readonly status: 'grown' | 'unreadable'
      readonly maxLines: number
      readonly error: string
    }

type ManifestDiff =
  | { readonly kind: 'no_base' }
  | { readonly kind: 'bootstrap'; readonly base: string }
  | { readonly kind: 'shrink_only'; readonly base: string }
  | { readonly kind: 'loosened'; readonly base: string; readonly errors: readonly string[] }
  | { readonly kind: 'unresolvable'; readonly base: string; readonly error: string }

type LegacyFreezeReport =
  | { readonly status: 'invalid_manifest'; readonly error: string }
  | {
      readonly status: 'checked'
      readonly files: readonly LegacyFileReport[]
      readonly manifestDiff: ManifestDiff
      readonly remainingFiles: number
      readonly remainingLines: number
    }

function countNonBlankLines(text: string): number {
  return text.split('\n').filter(line => line.trim() !== '').length
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function parseLegacyFreezeManifest(text: string, label: string): ManifestParse {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    return {
      kind: 'invalid',
      error: `${label}: not JSON: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  if (!isRecord(raw) || !Array.isArray(raw.files))
    return { kind: 'invalid', error: `${label}: expected an object with a \`files\` array` }
  const entries: LegacyFreezeEntry[] = []
  const seen = new Set<string>()
  for (const [i, e] of raw.files.entries()) {
    const at = `${label}: files[${i}]`
    if (!isRecord(e)) return { kind: 'invalid', error: `${at} is not an object` }
    const extra = Object.keys(e).filter(
      k => !(LEGACY_FREEZE_ENTRY_KEYS as readonly string[]).includes(k),
    )
    if (extra.length > 0)
      return { kind: 'invalid', error: `${at} has unknown key(s) ${extra.join(', ')}` }
    const { file, maxLines, replacement, sunsetTicket } = e
    if (
      typeof file !== 'string' ||
      file.trim() === '' ||
      file.startsWith('/') ||
      file.includes('..')
    )
      return { kind: 'invalid', error: `${at}.file must be a repo-relative path` }
    if (typeof maxLines !== 'number' || !Number.isInteger(maxLines) || maxLines < 1)
      return { kind: 'invalid', error: `${at}.maxLines must be a positive integer` }
    if (typeof replacement !== 'string' || replacement.trim() === '')
      return { kind: 'invalid', error: `${at}.replacement must name the C95 replacement primitive` }
    if (typeof sunsetTicket !== 'string' || sunsetTicket.trim() === '')
      return { kind: 'invalid', error: `${at}.sunsetTicket must name the retirement ticket` }
    if (seen.has(file)) return { kind: 'invalid', error: `${at}.file ${file} is listed twice` }
    seen.add(file)
    entries.push({ file, maxLines, replacement, sunsetTicket })
  }
  return { kind: 'parsed', entries }
}

function checkLegacyFile(root: string, entry: LegacyFreezeEntry): LegacyFileReport {
  const path = join(root, entry.file)
  if (!existsSync(path)) return { file: entry.file, status: 'retired', maxLines: entry.maxLines }
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    return {
      file: entry.file,
      status: 'unreadable',
      maxLines: entry.maxLines,
      error: `cannot read ${entry.file}: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  const lines = countNonBlankLines(text)
  if (lines <= entry.maxLines)
    return { file: entry.file, status: 'frozen', lines, maxLines: entry.maxLines }
  return {
    file: entry.file,
    status: 'grown',
    maxLines: entry.maxLines,
    error:
      `${entry.file} has ${lines} non-blank lines, over its frozen legacy ceiling of ${entry.maxLines} ` +
      `(+${lines - entry.maxLines}); this oracle is superseded (${entry.sunsetTicket}): build on ` +
      `${entry.replacement} instead, and keep bug fixes here line-neutral or shrinking`,
  }
}

/** Shrink-only diff of the manifest against `base`: raising a ceiling or dropping a still-live file loosens it. */
function diffManifestAgainstBase(
  root: string,
  base: string | null,
  current: readonly LegacyFreezeEntry[],
): ManifestDiff {
  if (base === null) return { kind: 'no_base' }
  const commit = git(root, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`])
  if (!commit.ok)
    return {
      kind: 'unresolvable',
      base,
      error: `cannot resolve base ${base}: ${commit.stderr || 'unknown ref'}`,
    }
  const listed = git(root, ['ls-tree', '--name-only', base, '--', LEGACY_FREEZE_MANIFEST])
  if (!listed.ok)
    return { kind: 'unresolvable', base, error: `git ls-tree ${base}: ${listed.stderr}` }
  if (listed.stdout.trim() === '') return { kind: 'bootstrap', base }
  const shown = git(root, ['show', `${base}:./${LEGACY_FREEZE_MANIFEST}`])
  if (!shown.ok) return { kind: 'unresolvable', base, error: `git show ${base}: ${shown.stderr}` }
  const parsed = parseLegacyFreezeManifest(shown.stdout, `${base}:${LEGACY_FREEZE_MANIFEST}`)
  if (parsed.kind === 'invalid') return { kind: 'unresolvable', base, error: parsed.error }
  const now = new Map(current.map(e => [e.file, e]))
  const errors: string[] = []
  for (const before of parsed.entries) {
    const after = now.get(before.file)
    if (after === undefined) {
      if (existsSync(join(root, before.file)))
        errors.push(
          `${before.file} was dropped from the freeze while the file still exists; delete the file first`,
        )
    } else if (after.maxLines > before.maxLines) {
      errors.push(
        `${before.file} maxLines raised ${before.maxLines} -> ${after.maxLines}; the freeze is shrink-only`,
      )
    }
  }
  return errors.length > 0 ? { kind: 'loosened', base, errors } : { kind: 'shrink_only', base }
}

function checkLegacyOracleFreeze(root: string, base: string | null): LegacyFreezeReport {
  let text: string
  try {
    text = readFileSync(join(root, LEGACY_FREEZE_MANIFEST), 'utf8')
  } catch (err) {
    return {
      status: 'invalid_manifest',
      error: `cannot read ${LEGACY_FREEZE_MANIFEST}: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  const parsed = parseLegacyFreezeManifest(text, LEGACY_FREEZE_MANIFEST)
  if (parsed.kind === 'invalid') return { status: 'invalid_manifest', error: parsed.error }
  const files = parsed.entries.map(e => checkLegacyFile(root, e))
  const live = files.filter(f => f.status !== 'retired')
  const remainingLines = files.reduce((sum, f) => sum + (f.status === 'frozen' ? f.lines : 0), 0)
  return {
    status: 'checked',
    files,
    manifestDiff: diffManifestAgainstBase(root, base, parsed.entries),
    remainingFiles: live.length,
    remainingLines,
  }
}

function legacyFreezeOk(r: LegacyFreezeReport): boolean {
  if (r.status === 'invalid_manifest') return false
  const diffOk = r.manifestDiff.kind !== 'loosened' && r.manifestDiff.kind !== 'unresolvable'
  return diffOk && r.files.every(f => f.status === 'retired' || f.status === 'frozen')
}

function formatManifestDiff(d: ManifestDiff): string {
  switch (d.kind) {
    case 'no_base':
      return 'manifest shrink-only diff skipped (no --base / KOVO_GATE_BASE_REF)'
    case 'bootstrap':
      return `manifest bootstrapped (absent at ${d.base})`
    case 'shrink_only':
      return `manifest shrink-only vs ${d.base}`
    case 'loosened':
      return `manifest LOOSENED vs ${d.base}`
    case 'unresolvable':
      return `manifest diff FAILED: ${d.error}`
    default: {
      const never: never = d
      throw new Error(`unhandled manifest diff ${JSON.stringify(never)}`)
    }
  }
}

function formatLegacyFreeze(r: LegacyFreezeReport): string[] {
  if (r.status === 'invalid_manifest') return [`legacy-oracle-freeze FAIL ${r.error}`]
  const retired = r.files.length - r.remainingFiles
  const lines = [
    `legacy-oracle-freeze ${legacyFreezeOk(r) ? 'PASS' : 'FAIL'}: ${r.remainingFiles} frozen legacy oracle ` +
      `file(s), ${r.remainingLines} legacy LOC remaining, ${retired} retired; ${formatManifestDiff(r.manifestDiff)}`,
  ]
  for (const f of r.files) {
    switch (f.status) {
      case 'retired':
        lines.push(`  ok   retired ${f.file} (delete its entry from ${LEGACY_FREEZE_MANIFEST})`)
        break
      case 'frozen':
        if (f.lines < f.maxLines)
          lines.push(
            `  ok   shrunk ${f.file} ${f.lines}/${f.maxLines} (lower maxLines to ${f.lines})`,
          )
        break
      case 'grown':
      case 'unreadable':
        lines.push(`  FAIL ${f.error}`)
        break
      default: {
        const never: never = f
        throw new Error(`unhandled legacy file report ${JSON.stringify(never)}`)
      }
    }
  }
  if (r.manifestDiff.kind === 'loosened')
    for (const e of r.manifestDiff.errors) lines.push(`  FAIL ${e}`)
  return lines
}

function formatReport(r: RegistryReport): string {
  switch (r.status) {
    case 'ok': {
      const table = isBranchKind(r.kind)
        ? 'ROUTE_BRANCH_DEBT in scripts/lib/zero-contention-ceilings.mts (drop the tuple at 0)'
        : 'scripts/check-zero-contention-registries.ts'
      const hint =
        r.count < r.ceiling ? ` (shrunk: lower the ${r.id} ceiling to ${r.count} in ${table})` : ''
      return `  ok   ${r.id} ${r.count}/${r.ceiling} ${r.file}${hint}`
    }
    case 'over_ceiling':
      return `  FAIL ${r.id} ${r.count}/${r.ceiling} ${r.error}`
    case 'uncountable':
      return `  FAIL ${r.id} ?/${r.ceiling} ${r.error}`
    default: {
      const never: never = r
      throw new Error(`unhandled report ${JSON.stringify(never)}`)
    }
  }
}

/** Every report line; branch-debt files exactly at their frozen ceiling fold into one summary line. */
function formatReports(reports: readonly RegistryReport[]): string[] {
  const atCeiling = (r: RegistryReport): boolean =>
    isBranchKind(r.kind) && r.status === 'ok' && r.count === r.ceiling
  const frozen = reports.filter(atCeiling)
  const branches = frozen.reduce((sum, r) => sum + r.ceiling, 0)
  return [
    ...reports.filter(r => !atCeiling(r)).map(formatReport),
    `  ok   route-branch-debt ${frozen.length} file(s) frozen at ${branches} route-identity branch(es)`,
  ]
}

/** CLI entry; exported so `scripts/run-static-checks.ts` runs it in-process (returns the exit code, never exits). */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const rootIdx = argv.indexOf('--root')
  if (rootIdx >= 0 && !argv[rootIdx + 1]) {
    console.error('check-zero-contention-registries: FAIL — --root requires a directory')
    return 1
  }
  const root = rootIdx >= 0 ? resolve(argv[rootIdx + 1]!) : REPO_ROOT
  const baseIdx = argv.indexOf('--base')
  if (baseIdx >= 0 && !argv[baseIdx + 1]) {
    console.error('check-zero-contention-registries: FAIL — --base requires a git ref')
    return 1
  }
  const base = baseIdx >= 0 ? argv[baseIdx + 1]! : process.env.KOVO_GATE_BASE_REF?.trim() || null
  const reports = checkZeroContentionRegistries(root)
  // Every ceiling is shrink-only vs the base (both literal ceiling tables of this checker's own tree).
  const ceilingDiff = diffCeilingsAgainstBase(REPO_ROOT, root, base)
  const legacyOracleFreeze = checkLegacyOracleFreeze(root, base)
  const generatedIndexes = await checkZeroContentionKinds(root)
  // C103 TP scenario registry (R1-R4: layout, closed grammar, neutral substrates, active floor vs base).
  const tpScenarios = checkTpScenarios(
    root,
    base === null ? { kind: 'skip_no_base' } : { kind: 'resolve', baseArg: base },
  )
  const ok =
    reports.every(r => r.status === 'ok') &&
    ceilingDiffOk(ceilingDiff) &&
    legacyFreezeOk(legacyOracleFreeze) &&
    generatedIndexes.every(zeroContentionKindOk) &&
    tpScenarios.kind === 'ok'
  const out = argv.includes('--json')
    ? JSON.stringify(
        { ok, reports, ceilingDiff, generatedIndexes, legacyOracleFreeze, tpScenarios },
        null,
        2,
      )
    : [
        `zero-contention-registries ${ok ? 'PASS' : 'FAIL'}`,
        ...formatReports(reports),
        ...formatCeilingDiff(ceilingDiff),
        ...generatedIndexes.flatMap(formatZeroContentionKind),
        ...formatLegacyFreeze(legacyOracleFreeze),
        ...(tpScenarios.kind === 'ok'
          ? [`  ok   tp-scenarios ${tpScenarios.summary}`, ...tpScenarios.warnings]
          : tpScenarios.lines.map(line => `  ${line}`)),
      ].join('\n')
  if (ok) console.log(out)
  else console.error(out)
  return ok ? 0 : 1
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isMain) {
  main().then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      console.error(
        `check-zero-contention-registries: FAIL — ${err instanceof Error ? err.message : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
