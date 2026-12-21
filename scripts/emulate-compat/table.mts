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

/**
 * Index a run through the Kovo compatibility layer by service and call, checking it against the plain run: every layer
 * record names a call the plain run made, and every probed service's calls are all there (fail closed, never a
 * partially joined table).
 */
export function joinLayer(run: ProbeRun, layer: ProbeRun): Map<string, Map<string, ProbeResult>> {
  const byService = new Map<string, Map<string, ProbeResult>>()
  for (const { service, call, result } of layer.records) {
    if (!run.records.some(r => r.service === service && r.call === call))
      throw new Error(`the layer run has ${service} / ${call}, which the plain run does not`)
    const calls = byService.get(service) ?? new Map<string, ProbeResult>()
    calls.set(call, result)
    byService.set(service, calls)
  }
  for (const { service, call } of run.records) {
    if (byService.has(service) && !byService.get(service)!.has(call))
      throw new Error(`the layer run probed ${service} but not ${service} / ${call}`)
  }
  return byService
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

/** The command that produces the layer column. */
const LAYER_COMMAND = '`node scripts/emulate-compat/run.mts --through-layer`'

/**
 * Render `docs/emulate-compat.md` from a probe run and, when one was made, the same probes through the Kovo
 * compatibility layer. Deterministic for given runs.
 */
export function renderMarkdown(run: ProbeRun, layer: ProbeRun | null): string {
  const joined =
    layer === null ? new Map<string, Map<string, ProbeResult>>() : joinLayer(run, layer)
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
    '- **With Kovo layer**: the same call with the Kovo compatibility layer (`packages/cli/assets/emulate-compat/`) in',
    `  front of Emulate, from ${LAYER_COMMAND}; **not run** for services the layer does not serve.`,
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
  lines.push(...table(['Service', ...RESULT_KINDS], right, summary), '')
  lines.push('## With the Kovo compatibility layer', '')
  if (layer === null)
    lines.push(`Not run yet: ${LAYER_COMMAND} fills this section and the results column.`)
  else {
    lines.push(
      `Counts without → with the layer, for the services it serves (Emulate \`${layer.emulate}\`).`,
      '',
    )
    const layerCounts = countsByService(layer)
    const rows = [...layerCounts.keys()]
      .sort()
      .map(service => [
        cell(service),
        ...RESULT_KINDS.map(
          kind => `${counts.get(service)![kind]} → ${layerCounts.get(service)![kind]}`,
        ),
      ])
    lines.push(...table(['Service', ...RESULT_KINDS], right, rows), '')
    const open = layer.records
      .filter(r => r.result.kind !== 'works')
      .sort((a, b) => a.service.localeCompare(b.service))
      .map(r => [
        cell(r.service),
        cell(r.call),
        r.result.kind,
        cell(describeResult(r.result).detail),
      ])
    if (open.length === 0) lines.push('Every probed call works through the layer.')
    else {
      lines.push('Calls that still do not work through the layer:', '')
      const header = ['Service', 'Call', 'With Kovo layer', 'Detail']
      lines.push(
        ...table(
          header,
          header.map((): Align => 'left'),
          open,
        ),
      )
    }
  }
  lines.push('', '## Results', '')
  const results: string[][] = []
  for (const service of services) {
    for (const record of run.records.filter(r => r.service === service)) {
      const { detail, fixable } = describeResult(record.result)
      const withLayer = joined.get(service)?.get(record.call)?.kind ?? 'not run'
      results.push([
        cell(service),
        cell(record.call),
        record.result.kind,
        withLayer,
        cell(detail),
        fixable,
      ])
    }
  }
  const resultsHeader = [
    'Service',
    'Call',
    'Result',
    'With Kovo layer',
    'Detail',
    'Fixable by translation?',
  ]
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
