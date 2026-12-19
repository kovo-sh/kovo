/**
 * check-council-report — <1s fail-closed lint for the Pino-parsed council report format
 * (`.agents/room-skills/council-plan/SKILL.md` Step 5), so Pino never renders blank seat dots or a
 * "The report gives no rationale for this change" gap.
 *
 * Contract (outside fenced code blocks):
 *   - `## Summary`, `## Changes`, `## Why each change`, `## Execution` appear exactly once, in that order;
 *   - `## Changes` opens with `<k> of 5 seats answered (<Seat, …>)` (k seats listed; a `dropped` clause when k < 5),
 *     followed by numbered lines `N. **<change>** — <n> of <m> seats · for: <Seat, …> [· against: <Seat, …>]
 *     · confidence: high|medium|low [· needs your sign-off (human-only-decisions.md#<1-5>)]` numbered 1..N,
 *     with m = k, n = the `for:` seat count, and `for:` / `against:` seats drawn from the answered seats
 *     (`(unanimous)` never replaces the explicit `for:` list);
 *   - `## Why each change` holds entries numbered 1..N (same N), each with a non-empty `**Why.**` paragraph;
 *   - every sign-off gate cites `human-only-decisions.md#1..#5` — delegated to the single authoritative
 *     `checkCouncilSignoffCitations` lint (which also enforces the `<pino-action>` split-card rule).
 *
 *   node scripts/check-council-report.mts [--json] [--variant <standard|bitter-lesson-3>] [--stdin] <report.md>
 *
 * `--variant bitter-lesson-3` validates a 3-seat council (`<k> of 3 seats answered`); default `standard` = 5 seats.
 *
 * Exit 0 = `OK`, 1 = violations (one `file:line kind: message` per line), 2 = usage / missing file.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { checkCouncilSignoffCitations } from './check-council-signoff-citations.mts'

const TAG = 'check-council-report'
/** Closed council-variant table: variant name → seat count. `standard` is the default 5-seat council. */
export const COUNCIL_VARIANTS = { standard: 5, 'bitter-lesson-3': 3 } as const
export type CouncilVariant = keyof typeof COUNCIL_VARIANTS

function isCouncilVariant(v: string): v is CouncilVariant {
  return Object.hasOwn(COUNCIL_VARIANTS, v)
}

/** Fail-closed variant resolution: unknown names throw. */
function resolveVariant(v: string): CouncilVariant {
  if (!isCouncilVariant(v))
    throw new RangeError(
      `unknown council variant: ${v} (expected one of ${Object.keys(COUNCIL_VARIANTS).join(', ')})`,
    )
  return v
}
const REQUIRED_SECTIONS = ['Summary', 'Changes', 'Why each change', 'Execution'] as const

export type CouncilReportViolationKind =
  | 'missing_section'
  | 'duplicate_section'
  | 'section_order'
  | 'missing_seats_header'
  | 'seats_header_mismatch'
  | 'malformed_change'
  | 'change_numbering'
  | 'missing_for_seats'
  | 'seat_count_mismatch'
  | 'unknown_seat'
  | 'missing_confidence'
  | 'no_changes'
  | 'why_numbering'
  | 'why_count_mismatch'
  | 'missing_why'
  | 'empty_why'
  | 'signoff_citation'

export interface CouncilReportViolation {
  /** 1-indexed source line. */
  line: number
  kind: CouncilReportViolationKind
  message: string
}

export interface CouncilReportLint {
  ok: boolean
  variant: CouncilVariant
  expectedSeats: number
  /** Seats answered per the `## Changes` header, or null when the header is missing / malformed. */
  seatsAnswered: number | null
  changes: number
  whyEntries: number
  violations: CouncilReportViolation[]
}

const FENCE = /^ {0,3}(`{3,}|~{3,})/
const H2 = /^ {0,3}##[ \t]+(.*?)[ \t#]*$/
const ANY_HEADING = /^ {0,3}#{1,6}[ \t]/
const TOP_ITEM = /^(\d+)\.[ \t]+(.*)$/
const SEATS_HEADER = /^(\d+) of (\d+) seats answered \(([^)]*)\)(.*)$/
const CHANGE = /^\*\*(.+?)\*\*[ \t]+—[ \t]+(\d+) of (\d+) seats?\b(.*)$/
const CONFIDENCE = /^confidence:[ \t]*(high|medium|low)$/
const UNANIMOUS = /\(unanimous\)/i
const WHY = /\*\*Why\.\*\*/

interface Section {
  title: string
  line: number
  body: { index: number; text: string }[]
}

/** Split into `##` sections, dropping fenced code lines (they never carry contract structure). */
function sections(lines: readonly string[]): Section[] {
  const out: Section[] = []
  let fence: string | null = null
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i]
    const f = FENCE.exec(text)
    if (fence) {
      if (f && f[1][0] === fence[0] && f[1].length >= fence.length) fence = null
      continue
    }
    if (f) {
      fence = f[1]
      continue
    }
    const h = H2.exec(text)
    if (h) out.push({ title: h[1].trim(), line: i + 1, body: [] })
    else if (out.length > 0) out.at(-1)?.body.push({ index: i, text })
  }
  return out
}

/** Top-level numbered items, each with every following line up to the next item or heading. */
function numberedItems(body: Section['body']): { n: number; line: number; lines: string[] }[] {
  const items: { n: number; line: number; lines: string[] }[] = []
  for (const { index, text } of body) {
    const m = TOP_ITEM.exec(text)
    if (m) items.push({ n: Number(m[1]), line: index + 1, lines: [m[2]] })
    else if (ANY_HEADING.test(text)) break
    else items.at(-1)?.lines.push(text)
  }
  return items
}

const seatList = (raw: string): string[] =>
  raw
    .split(',')
    .map(s => s.trim())
    .filter(s => s.length > 0)

function lintSections(found: Section[], violations: CouncilReportViolation[]): void {
  let lastIdx = -1
  let lastTitle = ''
  for (const title of REQUIRED_SECTIONS) {
    const hits = found.filter(s => s.title === title)
    if (hits.length === 0) {
      violations.push({
        line: 1,
        kind: 'missing_section',
        message: `missing required section \`## ${title}\` (order: ${REQUIRED_SECTIONS.map(t => `## ${t}`).join(', ')})`,
      })
      continue
    }
    for (const dup of hits.slice(1))
      violations.push({
        line: dup.line,
        kind: 'duplicate_section',
        message: `\`## ${title}\` appears more than once (first at line ${hits[0].line})`,
      })
    const idx = found.indexOf(hits[0])
    if (idx < lastIdx)
      violations.push({
        line: hits[0].line,
        kind: 'section_order',
        message: `\`## ${title}\` must come after \`## ${lastTitle}\``,
      })
    else {
      lastIdx = idx
      lastTitle = title
    }
  }
}

interface SeatsHeader {
  answered: number
  seats: string[]
}

function lintSeatsHeader(
  changes: Section,
  expectedSeats: number,
  violations: CouncilReportViolation[],
): SeatsHeader | null {
  const first = changes.body.find(l => l.text.trim() !== '')
  if (!first || TOP_ITEM.test(first.text)) {
    violations.push({
      line: first ? first.index + 1 : changes.line,
      kind: 'missing_seats_header',
      message: `\`## Changes\` must open with \`<k> of ${expectedSeats} seats answered (<Seat, …>)\` before the change list`,
    })
    return null
  }
  const line = first.index + 1
  const m = SEATS_HEADER.exec(first.text.trim())
  if (!m) {
    violations.push({
      line,
      kind: 'missing_seats_header',
      message: `expected \`<k> of ${expectedSeats} seats answered (<Seat, …>)\`, got: ${first.text.trim()}`,
    })
    return null
  }
  const answered = Number(m[1])
  const total = Number(m[2])
  const seats = seatList(m[3])
  if (total !== expectedSeats)
    violations.push({
      line,
      kind: 'seats_header_mismatch',
      message: `council has ${expectedSeats} seats, header says \`of ${total}\``,
    })
  if (answered > expectedSeats || seats.length !== answered)
    violations.push({
      line,
      kind: 'seats_header_mismatch',
      message: `header claims ${answered} seats answered but lists ${seats.length} (${seats.join(', ') || 'none'})`,
    })
  if (answered < expectedSeats && !/\bdropped\b/.test(m[4]))
    violations.push({
      line,
      kind: 'seats_header_mismatch',
      message: `${expectedSeats - answered} seat(s) missing: add \`· <Seat> dropped: <reason>\` to the header`,
    })
  return { answered, seats }
}

function lintChange(
  item: { n: number; line: number; lines: string[] },
  header: SeatsHeader | null,
  violations: CouncilReportViolation[],
): void {
  // A change line plus its wrapped continuation lines, up to the first blank line.
  const blank = item.lines.findIndex(l => l.trim() === '')
  const text = item.lines
    .slice(0, blank < 0 ? undefined : blank)
    .map(l => l.trim())
    .join(' ')
  const m = CHANGE.exec(text)
  const at = (kind: CouncilReportViolationKind, message: string): void => {
    violations.push({ line: item.line, kind, message: `change ${item.n}: ${message}` })
  }
  if (!m) {
    at(
      'malformed_change',
      'expected `N. **<change>** — <n> of <m> seats · for: <Seat, …> · confidence: high|medium|low`',
    )
    return
  }
  const support = Number(m[2])
  const of = Number(m[3])
  const segments = m[4]
    .split('·')
    .map(s => s.trim())
    .filter(s => s !== '')
  const forSeg = segments.find(s => /^for:/.test(s))
  const againstSeg = segments.find(s => /^against:/.test(s))
  if (!forSeg) {
    const why = UNANIMOUS.test(text) ? '`(unanimous)` does not name seats; ' : ''
    at(
      'missing_for_seats',
      `${why}add an explicit \`· for: <Seat, …>\` list so Pino can render seat dots`,
    )
  }
  const forSeats = forSeg ? seatList(forSeg.slice('for:'.length)) : []
  const againstSeats = againstSeg ? seatList(againstSeg.slice('against:'.length)) : []
  if (forSeg && forSeats.length !== support)
    at(
      'seat_count_mismatch',
      `claims ${support} supporting seats but \`for:\` lists ${forSeats.length}`,
    )
  if (header && of !== header.answered)
    at(
      'seat_count_mismatch',
      `\`of ${of} seats\` must equal the ${header.answered} seats that answered`,
    )
  if (support > of) at('seat_count_mismatch', `${support} of ${of} seats is impossible`)
  if (header && header.seats.length > 0)
    for (const seat of [...forSeats, ...againstSeats])
      if (!header.seats.includes(seat))
        at(
          'unknown_seat',
          `seat \`${seat}\` is not among the answered seats (${header.seats.join(', ')})`,
        )
  if (!segments.some(s => CONFIDENCE.test(s)))
    at('missing_confidence', 'add `· confidence: high|medium|low`')
}

function lintWhy(why: Section, changeCount: number, violations: CouncilReportViolation[]): number {
  const entries = numberedItems(why.body)
  entries.forEach((e, i) => {
    if (e.n !== i + 1)
      violations.push({
        line: e.line,
        kind: 'why_numbering',
        message: `entry numbered ${e.n}, expected ${i + 1}`,
      })
    const whyIdx = e.lines.findIndex(l => WHY.test(l))
    if (whyIdx < 0) {
      violations.push({
        line: e.line,
        kind: 'missing_why',
        message: `entry ${e.n} has no \`**Why.**\` paragraph (Pino shows "no rationale for this change")`,
      })
      return
    }
    const rest = e.lines[whyIdx].split(WHY)[1]?.trim() ?? ''
    const next = e.lines.slice(whyIdx + 1).find(l => l.trim() !== '')
    if (rest === '' && (!next || /^\s*\*\*/.test(next)))
      violations.push({
        line: e.line + whyIdx,
        kind: 'empty_why',
        message: `entry ${e.n} has an empty \`**Why.**\` paragraph`,
      })
  })
  if (entries.length !== changeCount)
    violations.push({
      line: why.line,
      kind: 'why_count_mismatch',
      message: `\`## Changes\` lists ${changeCount} change(s) but \`## Why each change\` has ${entries.length} entr(y/ies)`,
    })
  return entries.length
}

/** Pure lint over one council report markdown document. */
export function lintCouncilReport(
  markdown: string,
  opts: { variant: string } = { variant: 'standard' },
): CouncilReportLint {
  const variant = resolveVariant(opts.variant)
  const expectedSeats = COUNCIL_VARIANTS[variant]
  const violations: CouncilReportViolation[] = []
  const found = sections(markdown.split(/\r?\n/))
  lintSections(found, violations)

  const changes = found.find(s => s.title === 'Changes')
  let header: SeatsHeader | null = null
  let changeCount = 0
  if (changes) {
    header = lintSeatsHeader(changes, expectedSeats, violations)
    const items = numberedItems(changes.body)
    changeCount = items.length
    if (items.length === 0)
      violations.push({
        line: changes.line,
        kind: 'no_changes',
        message: '`## Changes` has no numbered change lines',
      })
    items.forEach((item, i) => {
      if (item.n !== i + 1)
        violations.push({
          line: item.line,
          kind: 'change_numbering',
          message: `change numbered ${item.n}, expected ${i + 1}`,
        })
      lintChange(item, header, violations)
    })
  }

  const why = found.find(s => s.title === 'Why each change')
  const whyEntries = why ? lintWhy(why, changeCount, violations) : 0

  for (const v of checkCouncilSignoffCitations(markdown).violations)
    violations.push({ line: v.line, kind: 'signoff_citation', message: `${v.kind}: ${v.message}` })

  violations.sort((a, b) => a.line - b.line)
  return {
    ok: violations.length === 0,
    variant,
    expectedSeats,
    seatsAnswered: header ? header.answered : null,
    changes: changeCount,
    whyEntries,
    violations,
  }
}

class UsageError extends Error {}

const USAGE = `usage: node scripts/${TAG}.mts [--json] [--variant <standard|bitter-lesson-3>] [--help] (--stdin | <report.md>)
  Lints a council report against Pino's Council UI format (section order, seat header, change lines,
  **Why.** rationale per change, sign-off citations). --variant selects the seat count (standard=5, bitter-lesson-3=3). Exit 0 = OK, 1 = violations, 2 = usage / missing file.`

function parseArgs(
  argv: readonly string[],
): { json: boolean; stdin: boolean; file: string | null; variant: CouncilVariant } | null {
  let json = false
  let variant: CouncilVariant = 'standard'
  let stdin = false
  const files: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? ''
    if (arg === '--help' || arg === '-h') return null
    if (arg === '--json') json = true
    else if (arg === '--variant' || arg.startsWith('--variant=')) {
      const value = arg === '--variant' ? argv[++i] : arg.slice('--variant='.length)
      if (value === undefined) throw new UsageError('--variant needs a value')
      if (!isCouncilVariant(value))
        throw new UsageError(
          `unknown --variant: ${value} (expected ${Object.keys(COUNCIL_VARIANTS).join('|')})`,
        )
      variant = value
    } else if (arg === '--stdin') stdin = true
    else if (arg.startsWith('-')) throw new UsageError(`unknown flag: ${arg}`)
    else files.push(arg)
  }
  if (stdin === files.length > 0) throw new UsageError('pass exactly one of --stdin or <report.md>')
  if (files.length > 1) throw new UsageError('pass a single report file')
  return { json, stdin, file: files[0] ?? null, variant }
}

function main(): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n${USAGE}\n`)
    process.exit(2)
  }
  if (!opts) {
    process.stdout.write(`${USAGE}\n`)
    process.exit(0)
  }
  const label = opts.file ?? '<stdin>'
  if (opts.file && (!existsSync(opts.file) || !statSync(opts.file).isFile())) {
    process.stderr.write(`${TAG}: no such file: ${opts.file}\n`)
    process.exit(2)
  }
  const report = lintCouncilReport(readFileSync(opts.file ?? 0, 'utf8'), {
    variant: opts.variant,
  })
  if (opts.json) process.stdout.write(`${JSON.stringify({ file: label, ...report }, null, 2)}\n`)
  else if (report.ok)
    process.stdout.write(
      `OK ${TAG}: ${label} — ${report.changes} change(s), ${report.seatsAnswered} of ${report.expectedSeats} seats\n`,
    )
  else {
    for (const v of report.violations)
      process.stderr.write(`FAIL [${TAG}] ${label}:${v.line} ${v.kind}: ${v.message}\n`)
    process.stderr.write(`${TAG}: ${report.violations.length} violation(s) in ${label}\n`)
  }
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
