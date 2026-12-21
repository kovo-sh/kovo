/**
 * Emulate compatibility probe results: the result ADT, a fail-closed parser for the JSON the probe container prints,
 * per-service counts, and the generated `docs/emulate-compat.md` table. Pure functions, no I/O (`run.mts` owns I/O).
 */

/** Whether a request/response translation layer in front of Emulate could close the gap (the probe author's call). */
export type Fixable = 'yes' | 'no' | 'unknown'

/**
 * One probe's outcome against the real vendor's documented behaviour, as observed through the vendor's own client:
 *   - `works`: the call behaves as the vendor does;
 *   - `differs`: the call runs, but the answer (shape, status, semantics) is not what the vendor returns;
 *   - `missing`: the route or feature does not exist in Emulate;
 *   - `unsafe`: Emulate accepts a credential the real vendor refuses.
 */
export type ProbeResult =
  | { kind: 'works' }
  | { kind: 'differs'; detail: string; fixable: Fixable }
  | { kind: 'missing'; route: string; fixable: Fixable }
  | { kind: 'unsafe'; detail: string; fixable: Fixable }

export type ResultKind = ProbeResult['kind']
export const RESULT_KINDS: readonly ResultKind[] = ['works', 'differs', 'missing', 'unsafe']

export interface ProbeRecord {
  service: string
  call: string
  result: ProbeResult
}

/** The probe container's whole output. */
export interface ProbeRun {
  /** Exact Emulate version under test. */
  emulate: string
  /** Exact vendor client library versions the probes ran with. */
  clients: Record<string, string>
  records: ProbeRecord[]
}

export type ServiceCounts = Record<ResultKind, number>

function assertNever(value: never): never {
  throw new Error(`unhandled probe result ${JSON.stringify(value)}`)
}

const FIXABLE: ReadonlySet<string> = new Set<Fixable>(['yes', 'no', 'unknown'])

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function nonEmptyString(value: unknown, where: string): string {
  if (typeof value !== 'string' || value.trim() === '')
    throw new Error(`${where} must be a non-empty string`)
  return value
}

function parseFixable(value: unknown, where: string): Fixable {
  if (typeof value !== 'string' || !FIXABLE.has(value))
    throw new Error(`${where} must be yes, no or unknown`)
  return value as Fixable
}

/** Parse one result, rejecting unknown kinds and missing or stray fields. */
export function parseResult(value: unknown, where: string): ProbeResult {
  if (!isObject(value)) throw new Error(`${where} must be an object`)
  const keys = Object.keys(value).sort().join(',')
  const expectKeys = (want: string): void => {
    if (keys !== want)
      throw new Error(`${where} (${String(value.kind)}) has fields {${keys}}, expected {${want}}`)
  }
  switch (value.kind) {
    case 'works':
      expectKeys('kind')
      return { kind: 'works' }
    case 'differs':
      expectKeys('detail,fixable,kind')
      return {
        kind: 'differs',
        detail: nonEmptyString(value.detail, `${where}.detail`),
        fixable: parseFixable(value.fixable, `${where}.fixable`),
      }
    case 'missing':
      expectKeys('fixable,kind,route')
      return {
        kind: 'missing',
        route: nonEmptyString(value.route, `${where}.route`),
        fixable: parseFixable(value.fixable, `${where}.fixable`),
      }
    case 'unsafe':
      expectKeys('detail,fixable,kind')
      return {
        kind: 'unsafe',
        detail: nonEmptyString(value.detail, `${where}.detail`),
        fixable: parseFixable(value.fixable, `${where}.fixable`),
      }
    default:
      throw new Error(
        `${where}.kind must be one of ${RESULT_KINDS.join(', ')}, got ${JSON.stringify(value.kind)}`,
      )
  }
}

/** Parse the probe container's JSON document; throws on any malformed record (fail closed, never a partial table). */
export function parseRun(value: unknown): ProbeRun {
  if (!isObject(value)) throw new Error('probe run must be an object')
  const emulate = nonEmptyString(value.emulate, 'emulate')
  if (!isObject(value.clients)) throw new Error('clients must be an object')
  const clients: Record<string, string> = {}
  for (const [name, version] of Object.entries(value.clients))
    clients[name] = nonEmptyString(version, `clients.${name}`)
  if (!Array.isArray(value.records) || value.records.length === 0)
    throw new Error('records must be a non-empty array')
  const seen = new Set<string>()
  const records = value.records.map((raw: unknown, i: number): ProbeRecord => {
    const where = `records[${i}]`
    if (!isObject(raw)) throw new Error(`${where} must be an object`)
    const service = nonEmptyString(raw.service, `${where}.service`)
    const call = nonEmptyString(raw.call, `${where}.call`)
    const key = `${service}\u0000${call}`
    if (seen.has(key)) throw new Error(`${where} duplicates ${service} / ${call}`)
    seen.add(key)
    return { service, call, result: parseResult(raw.result, `${where}.result`) }
  })
  return { emulate, clients, records }
}

/** Per-service counts of each result kind, services in first-seen order. */
export function countsByService(run: ProbeRun): Map<string, ServiceCounts> {
  const out = new Map<string, ServiceCounts>()
  for (const { service, result } of run.records) {
    const counts = out.get(service) ?? { works: 0, differs: 0, missing: 0, unsafe: 0 }
    counts[result.kind] += 1
    out.set(service, counts)
  }
  return out
}

/** The one-line detail and fixable cell for a result. */
export function describeResult(result: ProbeResult): { detail: string; fixable: Fixable | '' } {
  switch (result.kind) {
    case 'works':
      return { detail: '', fixable: '' }
    case 'differs':
    case 'unsafe':
      return { detail: result.detail, fixable: result.fixable }
    case 'missing':
      return { detail: `no ${result.route}`, fixable: result.fixable }
    default:
      return assertNever(result)
  }
}

/** Escape a Markdown table cell: one line, no column breaks. */
export function cell(text: string): string {
  return text.replace(/\s+/g, ' ').replaceAll('|', '\\|').trim()
}

type Align = 'left' | 'right'

/**
 * A Markdown table in the padded layout oxfmt writes, so the generated doc survives the repo's auto-format pass
 * byte-for-byte.
 */
export function table(
  header: readonly string[],
  align: readonly Align[],
  rows: readonly string[][],
): string[] {
  const width = (text: string): number => [...text].length
  const widths = header.map((h, i) => Math.max(3, width(h), ...rows.map(r => width(r[i]!))))
  const pad = (text: string, i: number): string => {
    const fill = ' '.repeat(widths[i]! - width(text))
    return align[i] === 'right' ? fill + text : text + fill
  }
  const line = (cells: readonly string[]): string => `| ${cells.map(pad).join(' | ')} |`
  const rule = widths.map((w, i) =>
    align[i] === 'right' ? `${'-'.repeat(w - 1)}:` : '-'.repeat(w),
  )
  return [line(header), `| ${rule.join(' | ')} |`, ...rows.map(line)]
}

/** Render `docs/emulate-compat.md` from a probe run. Deterministic for a given run. */
export function renderMarkdown(run: ProbeRun): string {
  const counts = countsByService(run)
  const services = [...counts.keys()].sort()
  const lines: string[] = [
    '# Emulate compatibility table',
    '',
    `<!-- Generated by \`node scripts/emulate-compat/run.mts\` from \`scripts/emulate-compat/results.json\`. Do not edit by hand. -->`,
    '',
    `How well [Emulate](https://github.com/vercel-labs/emulate) \`${run.emulate}\` stands in for each vendor when driven by the`,
    "vendor's own official client library (the code real apps run). Every request targets the Emulate container on an",
    'internal Docker network; no real vendor host or credential is ever used. Services run with the strictest seed Emulate',
    'offers (`strict_scopes: true` where it exists).',
    '',
    '- **works**: the call behaves as the vendor documents.',
    '- **differs**: the call runs, but the answer (shape, status, semantics) is not what the vendor returns.',
    '- **missing**: the route or feature does not exist in Emulate.',
    '- **unsafe**: Emulate accepts a credential the real vendor refuses.',
    '- **Fixable by translation?**: whether a request/response translation layer in front of Emulate could close the gap',
    '  (a judgment from the evidence: yes / no / unknown).',
    '',
    '## Summary',
    '',
  ]
  const summary: string[][] = []
  const total: ServiceCounts = { works: 0, differs: 0, missing: 0, unsafe: 0 }
  for (const service of services) {
    const c = counts.get(service)!
    for (const kind of RESULT_KINDS) total[kind] += c[kind]
    summary.push([cell(service), ...RESULT_KINDS.map(kind => String(c[kind]))])
  }
  summary.push(['**total**', ...RESULT_KINDS.map(kind => String(total[kind]))])
  const right: Align[] = ['left', 'right', 'right', 'right', 'right']
  lines.push(...table(['Service', ...RESULT_KINDS], right, summary), '', '## Results', '')
  const results: string[][] = []
  for (const service of services) {
    for (const record of run.records.filter(r => r.service === service)) {
      const { detail, fixable } = describeResult(record.result)
      results.push([cell(service), cell(record.call), record.result.kind, cell(detail), fixable])
    }
  }
  const resultsHeader = ['Service', 'Call', 'Result', 'Detail', 'Fixable by translation?']
  lines.push(
    ...table(
      resultsHeader,
      resultsHeader.map((): Align => 'left'),
      results,
    ),
  )
  lines.push('', '## Client libraries', '')
  const clients = Object.entries(run.clients)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, version]) => [`\`${cell(name)}\``, cell(version)])
  lines.push(...table(['Package', 'Version'], ['left', 'left'], clients), '')
  return lines.join('\n')
}
