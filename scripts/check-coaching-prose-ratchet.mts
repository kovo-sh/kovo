#!/usr/bin/env node
/**
 * Shrink-only coaching-prose ratchet (META-AND-BL-COACHING d, `$0`, deterministic).
 *
 * Canary autopsies tend to append English coaching text to the prove hint / oracle spec / swarm doctrine files, which
 * bloats every prompt and drifts from the kernel. This gate measures the coaching prose those files carry and fails
 * when the total grows past `scripts/coaching-prose-baseline.json`, so structural replacements (Council c85) can only
 * delete prose, never re-add it.
 *
 * Measurement is TypeScript-AST only (no regex): a prose literal is a string literal, no-substitution template or
 * template text segment whose cooked text holds at least one space (multi-word text). Module specifiers, literal
 * types and property-name keys are code, not prose, and never count. `bytes` = UTF-8 bytes of the cooked prose text,
 * `lines` = distinct source lines spanned by prose literals.
 *
 *   node scripts/check-coaching-prose-ratchet.mts [--root <dir>] [--baseline <path>] [--json]
 *   node scripts/check-coaching-prose-ratchet.mts --write-baseline   # initialize or tighten (never raise)
 *
 * The ratchet is on `totalProseBytes` (prose may move between the measured files); growth prints the per-file delta.
 * Measured: `COACHING_PROSE_FILES` plus every `*.ts` under `COACHING_PROSE_GLOB_DIRS` (per-kind SDK error cards). A
 * measured file without a baseline entry fails closed (exit 2): it enters at its exact bytes via `--write-baseline`.
 * With `KOVO_GATE_BASE_REF` set, the committed baseline may not be raised above the base ref either: the bytes of
 * files the base already measured may not grow, and a newly measured file's entry must equal its measured bytes (no
 * slack allowance, and prose deleted elsewhere never pays for it).
 * Exit: 0 pass, 1 prose growth (or a raised baseline), 2 usage / IO / corrupt baseline / missing or unmeasured file.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'

const SCHEMA = 'kovo.coaching-prose-baseline/v1'
export const COACHING_PROSE_BASELINE_REL = 'scripts/coaching-prose-baseline.json'

/** The coaching / hint / oracle-spec / swarm-doctrine files whose prose is ratcheted (repo-relative). */
const COACHING_PROSE_FILES: readonly string[] = [
  'src/server/verify/coding-prove/oracle-spec-registry.ts',
  'src/server/verify/coding-prove/oracle-spec-authz-rows.ts',
  'src/server/verify/coding-prove/oracle-spec-v8-rows.ts',
  'src/server/verify/coding-prove/oracle-spec-persona-preamble.ts',
  'src/server/verify/coding-prove/prove-rejection-diagnostics.ts',
  'src/server/engine/coding-swarm/swarm-floor.ts',
  'src/server/engine/coding-swarm/swarm-prompt-doctrine.ts',
  'src/server/verify/coding-prove/prove-reject-guidance.ts',
]

/** Directories whose every `*.ts` file is measured (fail-closed glob: a new file needs a baseline entry). */
const COACHING_PROSE_GLOB_DIRS: readonly string[] = [
  'src/server/verify/coding-prove/kovo-sdk-error-cards',
]

interface ProseMeasure {
  readonly bytes: number
  readonly lines: number
  readonly literals: number
}

export interface CoachingProseBaseline {
  readonly schema: typeof SCHEMA
  readonly totalProseBytes: number
  readonly totalProseLines: number
  readonly files: Readonly<Record<string, ProseMeasure>>
}

type RatchetVerdict =
  | { readonly kind: 'pass'; readonly deltas: readonly string[] }
  | { readonly kind: 'growth'; readonly deltas: readonly string[] }

class UsageError extends Error {
  readonly exitCode = 2
}

/** True when the literal is code (import/export specifier, literal type, property-name key), not prose. */
function isCodeLiteral(node: ts.Node): boolean {
  const p = node.parent
  if (ts.isImportDeclaration(p) || ts.isExportDeclaration(p) || ts.isExternalModuleReference(p))
    return true
  if (ts.isLiteralTypeNode(p) || ts.isImportTypeNode(p)) return true
  if (ts.isCallExpression(p) && p.expression.kind === ts.SyntaxKind.ImportKeyword) return true
  if (
    (ts.isPropertyAssignment(p) ||
      ts.isPropertySignature(p) ||
      ts.isPropertyDeclaration(p) ||
      ts.isMethodDeclaration(p) ||
      ts.isEnumMember(p)) &&
    p.name === node
  )
    return true
  return ts.isComputedPropertyName(p) || ts.isElementAccessExpression(p)
}

function proseText(node: ts.Node): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
    return isCodeLiteral(node) ? null : node.text
  if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node))
    return node.text
  return null
}

/** AST measurement of one source text's prose literals. */
function measureProseSource(fileName: string, text: string): ProseMeasure {
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lines = new Set<number>()
  let bytes = 0
  let literals = 0
  const visit = (node: ts.Node): void => {
    const prose = proseText(node)
    if (prose !== null && prose.includes(' ')) {
      bytes += Buffer.byteLength(prose, 'utf8')
      literals += 1
      const first = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
      const last = sf.getLineAndCharacterOfPosition(node.getEnd()).line
      for (let line = first; line <= last; line++) lines.add(line)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { bytes, lines: lines.size, literals }
}

/** `COACHING_PROSE_FILES` then each glob directory's `*.ts` files (sorted); a missing directory fails closed. */
function measuredFilesOf(root: string): readonly string[] {
  const globbed = COACHING_PROSE_GLOB_DIRS.flatMap(dir => {
    const abs = join(root, dir)
    if (!existsSync(abs))
      throw new UsageError(
        `${dir} missing under ${root}: a measured coaching directory was moved or deleted; update COACHING_PROSE_GLOB_DIRS`,
      )
    return readdirSync(abs)
      .filter(name => name.endsWith('.ts'))
      .sort()
      .map(name => `${dir}/${name}`)
  })
  return [...COACHING_PROSE_FILES, ...globbed]
}

/** Measure every measured file under `root`; a missing file fails closed (exit 2). */
export function measureCoachingProse(root: string): CoachingProseBaseline {
  const files: Record<string, ProseMeasure> = {}
  let totalProseBytes = 0
  let totalProseLines = 0
  for (const rel of measuredFilesOf(root)) {
    const abs = join(root, rel)
    if (!existsSync(abs))
      throw new UsageError(
        `${rel} missing under ${root}: a measured coaching file was moved or deleted; update COACHING_PROSE_FILES`,
      )
    const m = measureProseSource(rel, readFileSync(abs, 'utf8'))
    files[rel] = m
    totalProseBytes += m.bytes
    totalProseLines += m.lines
  }
  return { schema: SCHEMA, totalProseBytes, totalProseLines, files }
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0

/** Strict baseline decoder: schema, counts and the per-file sums must all agree (else exit 2). */
export function parseCoachingProseBaseline(text: string, label: string): CoachingProseBaseline {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    throw new UsageError(`${label}: invalid JSON (${err instanceof Error ? err.message : err})`)
  }
  if (!isRecord(raw) || raw.schema !== SCHEMA || !isRecord(raw.files))
    throw new UsageError(`${label}: not a ${SCHEMA} baseline`)
  if (!isCount(raw.totalProseBytes) || !isCount(raw.totalProseLines))
    throw new UsageError(
      `${label}: totalProseBytes / totalProseLines must be non-negative integers`,
    )
  const files: Record<string, ProseMeasure> = {}
  let bytes = 0
  let lines = 0
  for (const [rel, m] of Object.entries(raw.files)) {
    if (!isRecord(m) || !isCount(m.bytes) || !isCount(m.lines) || !isCount(m.literals))
      throw new UsageError(`${label}: files.${rel} must carry integer bytes / lines / literals`)
    files[rel] = { bytes: m.bytes, lines: m.lines, literals: m.literals }
    bytes += m.bytes
    lines += m.lines
  }
  if (bytes !== raw.totalProseBytes || lines !== raw.totalProseLines)
    throw new UsageError(`${label}: totals do not match the per-file sums (hand-edited baseline?)`)
  return {
    schema: SCHEMA,
    totalProseBytes: raw.totalProseBytes,
    totalProseLines: raw.totalProseLines,
    files,
  }
}

const signed = (n: number) => (n > 0 ? `+${n}` : String(n))

const bytesOf = (b: CoachingProseBaseline, rels: readonly string[]): number =>
  rels.reduce((sum, rel) => sum + (b.files[rel]?.bytes ?? 0), 0)

/** Measured files the baseline has no entry for (`--write-baseline` records them at their exact bytes). */
const unmeasuredOf = (baseline: CoachingProseBaseline, current: CoachingProseBaseline): string[] =>
  Object.keys(current.files).filter(rel => !Object.hasOwn(baseline.files, rel))

/**
 * Total-bytes ratchet over the files the baseline already measures (a file without an entry is never netted against
 * shrinkage elsewhere), with one `file: delta` line per file whose prose bytes changed.
 */
function compareCoachingProse(
  baseline: CoachingProseBaseline,
  current: CoachingProseBaseline,
): RatchetVerdict {
  const unmeasured = new Set(unmeasuredOf(baseline, current))
  const carried = Object.keys(current.files).filter(rel => !unmeasured.has(rel))
  const deltas: string[] = []
  for (const rel of [
    ...new Set([...Object.keys(baseline.files), ...Object.keys(current.files)]),
  ].sort()) {
    const was = baseline.files[rel]?.bytes ?? 0
    const now = current.files[rel]?.bytes ?? 0
    if (now !== was) deltas.push(`${rel}: ${signed(now - was)} bytes (${was} -> ${now})`)
  }
  return bytesOf(current, carried) > baseline.totalProseBytes
    ? { kind: 'growth', deltas }
    : { kind: 'pass', deltas }
}

/**
 * Base-ref comparator: the bytes of files the base baseline measured may not grow, and every file entering the
 * measured set records exactly its measured bytes (an entry padded above its measurement is a raised allowance).
 */
function raisedAgainstBase(
  base: CoachingProseBaseline,
  candidate: CoachingProseBaseline,
  current: CoachingProseBaseline,
): string[] {
  const entering = unmeasuredOf(base, candidate)
  const carried = candidate.totalProseBytes - bytesOf(candidate, entering)
  return [
    ...(carried > base.totalProseBytes
      ? [`totalProseBytes of base-measured files ${base.totalProseBytes} -> ${carried}`]
      : []),
    ...entering.flatMap(rel => {
      const recorded = candidate.files[rel]?.bytes ?? 0
      const measured = current.files[rel]?.bytes
      return recorded === measured
        ? []
        : [`${rel}: newly measured entry ${recorded} bytes != measured ${measured ?? 'absent'}`]
    }),
  ]
}

function writeBaseline(path: string, b: CoachingProseBaseline): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, `${JSON.stringify(b, null, 2)}\n`)
}

const USAGE =
  'Usage: node scripts/check-coaching-prose-ratchet.mts [--root <dir>] [--baseline <path>] [--write-baseline] [--json]'

function main(argv: readonly string[]): 0 | 1 | 2 {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      root: { type: 'string', default: '.' },
      baseline: { type: 'string' },
      'write-baseline': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const root = resolve(values.root)
  const baselinePath = resolve(values.baseline ?? join(root, COACHING_PROSE_BASELINE_REL))
  const baselineLabel = relative(process.cwd(), baselinePath).split(sep).join('/')
  const current = measureCoachingProse(root)
  const committed = existsSync(baselinePath)
    ? parseCoachingProseBaseline(readFileSync(baselinePath, 'utf8'), baselineLabel)
    : null

  if (values['write-baseline']) {
    const verdict = committed ? compareCoachingProse(committed, current) : null
    if (verdict?.kind === 'growth') {
      process.stderr.write(
        `${verdict.deltas.join('\n')}\nFAIL --write-baseline only initializes or tightens ${baselineLabel}; ` +
          'delete the new coaching prose instead of raising the allowance\n',
      )
      return 1
    }
    writeBaseline(baselinePath, current)
    process.stdout.write(
      `wrote ${baselineLabel}: totalProseBytes ${current.totalProseBytes}, totalProseLines ${current.totalProseLines}` +
        `${committed ? ` (was ${committed.totalProseBytes} / ${committed.totalProseLines})` : ''}\n`,
    )
    return 0
  }

  if (!committed)
    throw new UsageError(`${baselineLabel} missing (initialize with --write-baseline)`)
  const unmeasured = unmeasuredOf(committed, current)
  if (unmeasured.length > 0)
    throw new UsageError(
      `unmeasured coaching prose file(s) ${unmeasured.join(', ')}: no ${baselineLabel} entry; ` +
        'record them at their exact bytes with --write-baseline',
    )
  const base = enforceBaseRatchet({
    root,
    baselineRel: relative(root, baselinePath).split(sep).join('/'),
    candidate: committed,
    parse: parseCoachingProseBaseline,
    compare: (b, c) => raisedAgainstBase(b, c, current),
  })
  if (base.messages.length > 0) process.stderr.write(`${base.messages.join('\n')}\n`)
  if (base.exitCode !== 0) return base.exitCode
  const verdict = compareCoachingProse(committed, current)
  const delta = current.totalProseBytes - committed.totalProseBytes
  if (values.json) {
    process.stdout.write(
      `${JSON.stringify({
        kind: verdict.kind,
        ok: verdict.kind === 'pass',
        delta,
        deltas: verdict.deltas,
        baseline: { bytes: committed.totalProseBytes, lines: committed.totalProseLines },
        current: { bytes: current.totalProseBytes, lines: current.totalProseLines },
      })}\n`,
    )
    return verdict.kind === 'pass' ? 0 : 1
  }
  switch (verdict.kind) {
    case 'pass':
      process.stdout.write(
        `PASS coaching-prose ratchet: ${current.totalProseBytes}/${committed.totalProseBytes} bytes ` +
          `(${signed(delta)}), ${current.totalProseLines}/${committed.totalProseLines} lines\n`,
      )
      if (delta < 0)
        process.stdout.write(
          `NOTE shrunk below baseline (tighten with --write-baseline):\n  ${verdict.deltas.join('\n  ')}\n`,
        )
      return 0
    case 'growth':
      process.stderr.write(
        `${verdict.deltas.join('\n')}\nFAIL coaching-prose ratchet: ${current.totalProseBytes} > ` +
          `${committed.totalProseBytes} bytes (${signed(delta)}); replace coaching prose with a structural ` +
          'host primitive or a kernel-derived hint instead of appending text\n',
      )
      return 1
    default: {
      const never: never = verdict
      throw new Error(`unhandled coaching-prose verdict ${JSON.stringify(never)}`)
    }
  }
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(
      `check-coaching-prose-ratchet: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`,
    )
    process.exitCode = err instanceof UsageError ? err.exitCode : 2
  }
}
