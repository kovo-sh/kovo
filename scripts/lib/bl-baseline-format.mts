/**
 * Codec for `scripts/bl-heuristic-baseline.json` (`kovo.bl-heuristic-baseline/v1`).
 *
 * - `formatBlHeuristicBaseline`: compact deterministic text (one subdir per line, two file entries per line when the
 *   pair fits in `BL_BASELINE_LINE_WIDTH` columns); `JSON.parse` of the output deep-equals the input.
 * - `decodeBlHeuristicBaseline`: strict schema decode that recomputes every subdir and the total from the per-file
 *   tables and returns `invalid_input` on any mismatch (fail closed: a hand-edited allowance cannot drift from its
 *   file-level evidence). The optional `debt` totals (`bl-debt-totals.mts`) decode strictly; absent = `untracked`.
 */
import { randomUUID } from 'node:crypto'
import { closeSync, openSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { BlFileCountTable, BlHeuristicBaseline, BlHeuristicCounts } from './bl-audit-debt.mts'
import { decodeBlDebt, formatBlDebtLines } from './bl-debt-totals.mts'

export const BL_HEURISTIC_BASELINE_SCHEMA = 'kovo.bl-heuristic-baseline/v1'
export const BL_ROOT_CLUSTER = '<root>'
/** Layout width for packing two file entries on one line (a single over-wide entry keeps its own line). */
const BL_BASELINE_LINE_WIDTH = 120
const METRICS = ['regexHits', 'wordlistSets'] as const

/** Ratchet subdir: the first path segment, or `<root>` for top-level files. */
export function blSubdirOf(file: string): string {
  const slash = file.indexOf('/')
  return slash < 0 ? BL_ROOT_CLUSTER : file.slice(0, slash)
}

const q = (s: string) => JSON.stringify(s)
const countsInline = (c: BlHeuristicCounts) =>
  `{ "regexHits": ${c.regexHits}, "wordlistSets": ${c.wordlistSets} }`

/** `{ "k": v, ... }` body lines at `indent`, packing two entries per line when they fit the width. */
function packedEntries(table: Readonly<Record<string, number>>, indent: string): string[] {
  const entries = Object.entries(table).map(([k, v]) => `${q(k)}: ${v}`)
  const lines: string[] = []
  for (let i = 0; i < entries.length;) {
    const last = (j: number) => (j === entries.length - 1 ? '' : ',')
    const pair = i + 1 < entries.length ? `${entries[i]}, ${entries[i + 1]}${last(i + 1)}` : null
    if (pair !== null && indent.length + pair.length <= BL_BASELINE_LINE_WIDTH) {
      lines.push(`${indent}${pair}`)
      i += 2
    } else {
      lines.push(`${indent}${entries[i]}${last(i)}`)
      i += 1
    }
  }
  return lines
}

function block(key: string, body: string[], indent: string, trailingComma: boolean): string[] {
  const close = `${indent}}${trailingComma ? ',' : ''}`
  return body.length === 0
    ? [`${indent}${q(key)}: {}${trailingComma ? ',' : ''}`]
    : [`${indent}${q(key)}: {`, ...body, close]
}

/** Compact deterministic baseline text (newline-terminated). */
export function formatBlHeuristicBaseline(b: BlHeuristicBaseline): string {
  const subdirs = Object.entries(b.subdirs)
  const subdirLines = subdirs.map(
    ([k, c], i) => `    ${q(k)}: ${countsInline(c)}${i === subdirs.length - 1 ? '' : ','}`,
  )
  return `${[
    '{',
    `  "schema": ${q(b.schema)},`,
    `  "root": ${q(b.root)},`,
    `  "total": ${countsInline(b.total)},`,
    ...formatBlDebtLines(b.debt, '  '),
    ...block('subdirs', subdirLines, '  ', true),
    '  "files": {',
    ...block('regexHits', packedEntries(b.files.regexHits, '      '), '    ', true),
    ...block('wordlistSets', packedEntries(b.files.wordlistSets, '      '), '    ', false),
    '  }',
    '}',
  ].join('\n')}\n`
}

/** Publish the compact baseline with a same-directory rename (never a torn file). */
export function writeBlHeuristicBaseline(filePath: string, b: BlHeuristicBaseline): void {
  const tempPath = join(dirname(filePath), `.bl-baseline-${randomUUID()}.tmp`)
  const fd = openSync(tempPath, 'wx')
  try {
    try {
      writeFileSync(fd, formatBlHeuristicBaseline(b))
    } finally {
      closeSync(fd)
    }
    renameSync(tempPath, filePath)
  } catch (error) {
    rmSync(tempPath, { force: true })
    throw error
  }
}

export type BlBaselineDecode =
  | { readonly kind: 'ok'; readonly baseline: BlHeuristicBaseline }
  | { readonly kind: 'invalid_input'; readonly reason: string }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
const isCounts = (v: unknown): v is BlHeuristicCounts =>
  isRecord(v) && isCount(v.regexHits) && isCount(v.wordlistSets)
const sameCounts = (a: BlHeuristicCounts, b: BlHeuristicCounts) =>
  a.regexHits === b.regexHits && a.wordlistSets === b.wordlistSets
const showCounts = (c: BlHeuristicCounts) => `${c.regexHits}/${c.wordlistSets}`

/** Every subdir and the total must equal the sums recomputed from the per-file tables; null when consistent. */
function integrityMismatch(b: BlHeuristicBaseline): string | null {
  const zero = (): BlHeuristicCounts => ({ regexHits: 0, wordlistSets: 0 })
  const fromFiles: Record<string, BlHeuristicCounts> = {}
  const total = zero()
  for (const metric of METRICS) {
    for (const [file, n] of Object.entries(b.files[metric])) {
      const sub = (fromFiles[blSubdirOf(file)] ??= zero())
      sub[metric] += n
      total[metric] += n
    }
  }
  for (const sub of new Set([...Object.keys(fromFiles), ...Object.keys(b.subdirs)])) {
    const want = fromFiles[sub] ?? zero()
    const got = b.subdirs[sub]
    // A zero-hit subdir may be listed (scan saw only clean files) or omitted; anything else must match exactly.
    if (got === undefined ? !sameCounts(want, zero()) : !sameCounts(want, got))
      return `subdir '${sub}' declares ${got ? showCounts(got) : 'nothing'} but files sum to ${showCounts(want)}`
  }
  if (!sameCounts(total, b.total))
    return `total declares ${showCounts(b.total)} but files sum to ${showCounts(total)}`
  return null
}

/** Strict schema decode + subdir/total integrity recomputation (regexHits/wordlistSets). */
export function decodeBlHeuristicBaseline(text: string, label: string): BlBaselineDecode {
  const invalid = (why: string): BlBaselineDecode => ({
    kind: 'invalid_input',
    reason: `bl-heuristic baseline ${label}: ${why}`,
  })
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    return invalid(`corrupt JSON (${(err as Error).message})`)
  }
  if (!isRecord(raw) || raw.schema !== BL_HEURISTIC_BASELINE_SCHEMA)
    return invalid(`expected schema ${BL_HEURISTIC_BASELINE_SCHEMA}`)
  const { root, total, subdirs: rawSubdirs, files: rawFiles, debt: rawDebt } = raw
  if (typeof root !== 'string' || !isCounts(total) || !isRecord(rawSubdirs) || !isRecord(rawFiles))
    return invalid('expected { root, total, subdirs, files }')
  const subdirs: Record<string, BlHeuristicCounts> = {}
  for (const [k, v] of Object.entries(rawSubdirs)) {
    if (!isCounts(v)) return invalid(`malformed subdir '${k}'`)
    subdirs[k] = { regexHits: v.regexHits, wordlistSets: v.wordlistSets }
  }
  const files: BlFileCountTable = { regexHits: {}, wordlistSets: {} }
  for (const metric of METRICS) {
    const table = rawFiles[metric]
    if (!isRecord(table)) return invalid(`files.${metric}: expected { <file>: count }`)
    for (const [k, v] of Object.entries(table)) {
      if (!isCount(v)) return invalid(`malformed files.${metric} entry '${k}'`)
      files[metric][k] = v
    }
  }
  const debt = decodeBlDebt(rawDebt)
  if (debt.kind === 'invalid') return invalid(debt.why)
  const baseline: BlHeuristicBaseline = {
    schema: BL_HEURISTIC_BASELINE_SCHEMA,
    root,
    total: { regexHits: total.regexHits, wordlistSets: total.wordlistSets },
    subdirs,
    files,
    debt: debt.debt,
  }
  const mismatch = integrityMismatch(baseline)
  return mismatch === null ? { kind: 'ok', baseline } : invalid(`integrity mismatch: ${mismatch}`)
}

/**
 * The ONE re-derivation of a baseline's derived counts: `doc` (e.g. the host shrink-only fence's per-key projection,
 * whose subdir totals and per-file counts were each lowered independently) with every subdir and the total recomputed
 * from its own per-file tables, then strictly decoded. Subdirs `doc` lists keep their order (a zero-hit one stays
 * listed); a subdir only its files name is appended. `not_bl` when `doc` does not declare this schema.
 */
export function rederiveBlHeuristicBaseline(
  doc: unknown,
  label: string,
): BlBaselineDecode | { readonly kind: 'not_bl' } {
  if (!isRecord(doc) || doc.schema !== BL_HEURISTIC_BASELINE_SCHEMA) return { kind: 'not_bl' }
  const files = isRecord(doc.files) ? doc.files : {}
  const zero = (): Record<string, number> => ({ regexHits: 0, wordlistSets: 0 })
  const listed = isRecord(doc.subdirs) ? Object.keys(doc.subdirs) : []
  const subdirs: Record<string, Record<string, number>> = Object.fromEntries(
    listed.map(k => [k, zero()]),
  )
  const total = zero()
  for (const metric of METRICS) {
    const table = files[metric]
    if (!isRecord(table)) continue // the strict decode below names the malformed table
    for (const [file, n] of Object.entries(table)) {
      if (!isCount(n))
        continue // ditto
      ;(subdirs[blSubdirOf(file)] ??= zero())[metric] += n
      total[metric] += n
    }
  }
  return decodeBlHeuristicBaseline(JSON.stringify({ ...doc, total, subdirs }), label)
}
