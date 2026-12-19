/**
 * check-council-signoff-citations — fail-closed lint for council blueprints / reports
 * (DECISION: ENCODE-COUNCIL-SIGNOFF-CITATIONS → a).
 *
 * Every council sign-off gate must cite the numbered rule that makes it human-only:
 * `human-only-decisions.md#1` … `human-only-decisions.md#5`. An item that cannot cite a valid rule does not
 * need sign-off, so an uncited, unnumbered (`human-only-decisions.md` alone) or out-of-range (`#0`, `#6`, `#99`)
 * gate is a violation.
 *
 * A sign-off gate is any of the following outside fenced code blocks (inline code spans never trigger a gate):
 *   - a bullet / numbered item containing `needs your sign-off` (case-insensitive);
 *   - a top-level bullet / numbered item inside a `##`–`######` heading section titled `… Human Sign-Off …`;
 *   - a bullet / numbered item starting with a bold `**H<n>` label (`- **H1**`, `1. **H2 (…)**`);
 *   - a heading whose title starts with `H<n>` (`### H3 — …`, `### **H3**`);
 *   - an inline `humanSignOff: true` marker.
 * The citation scope of an item is its own line plus its continuation lines (until the next blank line,
 * heading, list item or fence); the scope of a heading gate is its body up to the next heading.
 *
 * Split-card rule (DECISION: SPLIT-SIGNOFF-AND-RECOMMENDED-CARDS) over unfenced `<pino-action>` cards:
 *   - a sign-off card (its tag / question / options cite `human-only-decisions.md#1..#5` or name a sign-off /
 *     `H<n>` gate) must not carry a `recommended` option;
 *   - a mixed document (cited sign-off gates plus non-sign-off items: a non-gate sibling of a gate list item,
 *     or a non-sign-off card) needs a separate core card WITH `recommended` and a sign-off card WITHOUT it.
 * Documents without `<pino-action>` cards only get the citation check.
 *
 * `--blueprint` (council-plan Step 4b on `<blueprint.md>`) adds the Motivating-Examples-First rule on top:
 *   - the first unfenced `##` heading must be `Motivating Examples` (optionally numbered: `## 1. Motivating Examples`);
 *   - that section (up to the next `#` / `##` heading) needs >= 100 chars of unfenced plain prose, explicit
 *     `BEFORE` and `AFTER` labels (headings, prose or comments inside fences), and a closed, non-empty fenced
 *     code block with the concrete BEFORE / AFTER script or artifact.
 * Without `--blueprint` the report mode is unchanged.
 *
 *   node scripts/check-council-signoff-citations.mts [--json] [--stdin] [--blueprint] <file.md> [file.md ...]
 *
 * Exit 0 = clean (or no gates / cards), 1 = violations, 2 = usage / missing file. `--help` prints usage.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const TAG = 'check-council-signoff-citations'
const RULE_FILE = 'human-only-decisions.md'

export type SignoffTrigger =
  | 'needs_your_signoff'
  | 'signoff_section_item'
  | 'h_gate'
  | 'human_signoff_marker'
  | 'pino_action_card'
  | 'blueprint_motivating_examples'

export type SignoffViolationKind =
  | 'uncited'
  | 'unnumbered_citation'
  | 'invalid_rule'
  | 'signoff_card_recommended'
  | 'missing_core_card'
  | 'missing_signoff_card'
  | 'unclosed_card'
  | 'missing_motivating_examples_first'
  | 'missing_opening_prose'
  | 'missing_before_after_examples'
  | 'missing_code_example'

export interface SignoffViolation {
  file: string
  /** 1-indexed line of the gate's first line. */
  line: number
  kind: SignoffViolationKind
  triggers: SignoffTrigger[]
  /** Out-of-range / malformed citations found in the gate scope (empty unless `invalid_rule`). */
  invalidCitations: string[]
  text: string
  message: string
}

export interface SignoffCitationReport {
  ok: boolean
  file: string
  /** Number of sign-off gates detected. */
  gates: number
  /** Number of unfenced `<pino-action>` cards detected. */
  cards: number
  violations: SignoffViolation[]
}

const FENCE = /^ {0,3}(`{3,}|~{3,})/
const HEADING = /^ {0,3}(#{1,6})[ \t]+(.*?)[ \t#]*$/
const LIST_ITEM = /^([ \t]*)(?:[-*+]|\d{1,9}[.)])[ \t]+(.*)$/
const NEEDS_SIGNOFF = /needs[ \t]+your[ \t]+sign-?off/i
const SIGNOFF_SECTION = /human[ \t]+sign-?off/i
const H_LABEL_ITEM = /^\*\*H\d+\b/
const H_LABEL_HEADING = /^(?:\*\*)?H\d+\b/
const SIGNOFF_MARKER = /["']?\bhumanSignOff["']?[ \t]*:[ \t]*true\b/
const CITATION = /human-only-decisions\.md(#[^\s)\]>`'"|]*)?/g
const VALID_FRAGMENT = /^#[1-5]$/
const TRAILING_PUNCT = /[.,;:!?*_]+$/
const ATTRS = String.raw`((?:"[^"]*"|'[^']*'|[^'">])*)`
const CARD = new RegExp(String.raw`<pino-action(?=[\s>])${ATTRS}>([\s\S]*?)</pino-action\s*>`, 'g')
const CARD_OPEN = /<pino-action(?=[\s>])/g
const OPTION = new RegExp(String.raw`<option(?=[\s>/])${ATTRS}>`, 'g')
const ATTR = /([A-Za-z_:][-\w:.]*)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?/g
const SIGNOFF_CARD_TEXT = /human-only-decisions\.md#[1-5](?!\d)|(?<!non[- ]?)\bsign[- ]?off/i
const H_GATE_TOKEN = /\bH[1-9]\d*\b/
const MOTIVATING_TITLE = /^(?:§?\d+(?:\.\d+)*[.)]?[ \t]+)?[*_]*motivating[ \t]+examples\b/i
const BEFORE_LABEL = /\bbefore\b/i
const AFTER_LABEL = /\bafter\b/i
const MIN_OPENING_PROSE = 100

/** Which rule set the lint applies: the default report checks, or report checks plus Motivating-Examples-First. */
type LintMode = 'report' | 'blueprint'

/** Fence role of a line: outside any fence, or the opener / body / closer of a fenced code block. */
type FenceRole = 'none' | 'open' | 'body' | 'close'

interface Line {
  index: number
  text: string
  fence: FenceRole
}

interface Gate {
  start: number
  scope: string[]
  triggers: Set<SignoffTrigger>
}

/** Inline code spans removed so documentation like `` `needs your sign-off` `` never opens a gate. */
function stripInlineCode(text: string): string {
  return text.replace(/(`+)[^`]*?\1/g, '')
}

function indentWidth(ws: string): number {
  let w = 0
  for (const ch of ws) w += ch === '\t' ? 4 - (w % 4) : 1
  return w
}

function markFences(lines: readonly string[]): Line[] {
  const out: Line[] = []
  let open: { ch: string; len: number } | null = null
  lines.forEach((text, index) => {
    const m = FENCE.exec(text)
    if (open) {
      const closes = m !== null && m[1][0] === open.ch && m[1].length >= open.len
      const close = closes && text.trim().replace(/^[`~]+/, '') === ''
      out.push({ index, text, fence: close ? 'close' : 'body' })
      if (close) open = null
      return
    }
    if (m) {
      open = { ch: m[1][0], len: m[1].length }
      out.push({ index, text, fence: 'open' })
      return
    }
    out.push({ index, text, fence: 'none' })
  })
  return out
}

const isFenced = (l: Line): boolean => l.fence !== 'none'

const isBlank = (l: Line): boolean => l.text.trim() === ''
const isBoundary = (l: Line): boolean =>
  isFenced(l) || isBlank(l) || HEADING.test(l.text) || LIST_ITEM.test(l.text)

/** Item / paragraph scope: the start line plus lazy continuation lines. */
function paragraphScope(lines: readonly Line[], start: number): string[] {
  const scope = [lines[start].text]
  for (let i = start + 1; i < lines.length && !isBoundary(lines[i]); i++) scope.push(lines[i].text)
  return scope
}

/** Heading scope: the heading line plus its body (fenced lines excluded) up to the next heading. */
function headingScope(lines: readonly Line[], start: number): string[] {
  const scope = [lines[start].text]
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i]
    if (!isFenced(l) && HEADING.test(l.text)) break
    if (!isFenced(l)) scope.push(l.text)
  }
  return scope
}

function hasValidCitation(gate: Gate): boolean {
  return gate.scope.some(text =>
    [...text.matchAll(CITATION)].some(m =>
      VALID_FRAGMENT.test((m[1] ?? '').replace(TRAILING_PUNCT, '')),
    ),
  )
}

function classify(gate: Gate, file: string): SignoffViolation | null {
  let valid = 0
  let unnumbered = 0
  const invalid: string[] = []
  for (const text of gate.scope) {
    for (const m of text.matchAll(CITATION)) {
      const fragment = (m[1] ?? '').replace(TRAILING_PUNCT, '')
      if (fragment === '') unnumbered++
      else if (VALID_FRAGMENT.test(fragment)) valid++
      else invalid.push(`${RULE_FILE}${fragment}`)
    }
  }
  if (invalid.length === 0 && valid > 0) return null
  const kind: SignoffViolationKind =
    invalid.length > 0 ? 'invalid_rule' : unnumbered > 0 ? 'unnumbered_citation' : 'uncited'
  const message =
    kind === 'invalid_rule'
      ? `sign-off gate cites an invalid rule (${invalid.join(', ')}); only ${RULE_FILE}#1..#5 exist`
      : kind === 'unnumbered_citation'
        ? `sign-off gate cites ${RULE_FILE} without a rule number; cite ${RULE_FILE}#1..#5`
        : `sign-off gate has no ${RULE_FILE}#1..#5 citation; cite the rule or drop the sign-off`
  return {
    file,
    line: gate.start + 1,
    kind,
    triggers: [...gate.triggers].sort(),
    invalidCitations: invalid,
    text: gate.scope[0].trim(),
    message,
  }
}

/** Pure check over one markdown document. */
export function checkCouncilSignoffCitations(
  markdown: string,
  fileLabel = '<input>',
  mode: LintMode = 'report',
): SignoffCitationReport {
  const lines = markFences(markdown.split(/\r?\n/))
  const gates = new Map<number, Gate>()
  const addGate = (start: number, scope: string[], trigger: SignoffTrigger): void => {
    const existing = gates.get(start)
    if (existing) existing.triggers.add(trigger)
    else gates.set(start, { start, scope, triggers: new Set([trigger]) })
  }

  let section: { level: number; itemIndent: number | null } | null = null
  let itemStart: number | null = null
  let headingIndex = -1
  const items: ListItemPos[] = []
  for (const l of lines) {
    if (isFenced(l)) {
      itemStart = null
      continue
    }
    const heading = HEADING.exec(l.text)
    if (heading) {
      itemStart = null
      headingIndex = l.index
      const level = heading[1].length
      const title = stripInlineCode(heading[2])
      if (section && level <= section.level) section = null
      if (level >= 2 && SIGNOFF_SECTION.test(title)) section = { level, itemIndent: null }
      if (H_LABEL_HEADING.test(title)) addGate(l.index, headingScope(lines, l.index), 'h_gate')
      if (NEEDS_SIGNOFF.test(title))
        addGate(l.index, headingScope(lines, l.index), 'needs_your_signoff')
      if (SIGNOFF_MARKER.test(title))
        addGate(l.index, headingScope(lines, l.index), 'human_signoff_marker')
      continue
    }
    if (isBlank(l)) {
      itemStart = null
      continue
    }
    const item = LIST_ITEM.exec(l.text)
    if (item) {
      itemStart = l.index
      const scope = paragraphScope(lines, l.index)
      const body = stripInlineCode(scope.join('\n'))
      const indent = indentWidth(item[1])
      items.push({ index: l.index, section: headingIndex, indent })
      if (section) {
        section.itemIndent ??= indent
        if (indent <= section.itemIndent) addGate(l.index, scope, 'signoff_section_item')
      }
      if (H_LABEL_ITEM.test(item[2])) addGate(l.index, scope, 'h_gate')
      if (NEEDS_SIGNOFF.test(body)) addGate(l.index, scope, 'needs_your_signoff')
      if (SIGNOFF_MARKER.test(body)) addGate(l.index, scope, 'human_signoff_marker')
      continue
    }
    // Plain paragraph line: continuation of an open list item (already scanned) or free prose.
    if (itemStart === null && SIGNOFF_MARKER.test(stripInlineCode(l.text)))
      addGate(l.index, paragraphScope(lines, l.index), 'human_signoff_marker')
  }

  const ordered = [...gates.values()].sort((a, b) => a.start - b.start)
  const citationViolations = ordered
    .map(g => classify(g, fileLabel))
    .filter((v): v is SignoffViolation => v !== null)
  const cited = ordered.some(hasValidCitation)
  const card = checkSplitCards(lines, fileLabel, cited, hasNonGateSibling(items, gates))
  const blueprint = mode === 'blueprint' ? checkMotivatingExamplesFirst(lines, fileLabel) : []
  const violations = [...blueprint, ...citationViolations, ...card.violations].sort(
    (a, b) => a.line - b.line,
  )
  return {
    ok: violations.length === 0,
    file: fileLabel,
    gates: ordered.length,
    cards: card.cards,
    violations,
  }
}

interface ListItemPos {
  index: number
  /** Line index of the enclosing heading (-1 before the first heading). */
  section: number
  indent: number
}

/** A non-gate list item at the same depth and under the same heading as a gate item (a mixed list). */
function hasNonGateSibling(
  items: readonly ListItemPos[],
  gates: ReadonlyMap<number, Gate>,
): boolean {
  const gateSlots = new Set(
    items.filter(i => gates.has(i.index)).map(i => `${i.section}:${i.indent}`),
  )
  return items.some(i => !gates.has(i.index) && gateSlots.has(`${i.section}:${i.indent}`))
}

interface Card {
  line: number
  head: string
  signoff: boolean
  /** 1-indexed lines of `<option … recommended>` tags. */
  recommendedLines: number[]
}

const lineAt = (text: string, offset: number): number => text.slice(0, offset).split('\n').length

function hasAttr(attrs: string, name: string): boolean {
  return [...attrs.matchAll(ATTR)].some(m => m[1].toLowerCase() === name)
}

/** Unfenced cards; inline code spans are blanked so prose like `` `<pino-action>` `` is never a card. */
function parseCards(lines: readonly Line[]): { cards: Card[]; unclosed: number[] } {
  const text = lines.map(l => (isFenced(l) ? '' : stripInlineCode(l.text))).join('\n')
  const cards: Card[] = []
  const spans: [number, number][] = []
  for (const m of text.matchAll(CARD)) {
    const start = m.index
    spans.push([start, start + m[0].length])
    const bodyStart = start + '<pino-action'.length + m[1].length + 1
    const recommendedLines = [...m[2].matchAll(OPTION)]
      .filter(o => hasAttr(o[1], 'recommended'))
      .map(o => lineAt(text, bodyStart + o.index))
    const cardText = `${m[1]}\n${m[2]}`
    cards.push({
      line: lineAt(text, start),
      head: `<pino-action${m[1]}>`.trim(),
      signoff: SIGNOFF_CARD_TEXT.test(cardText) || H_GATE_TOKEN.test(cardText),
      recommendedLines,
    })
  }
  const unclosed = [...text.matchAll(CARD_OPEN)]
    .map(m => m.index)
    .filter(at => !spans.some(([s, e]) => at >= s && at < e))
    .map(at => lineAt(text, at))
  return { cards, unclosed }
}

function cardViolation(
  file: string,
  line: number,
  kind: SignoffViolationKind,
  text: string,
  message: string,
): SignoffViolation {
  return { file, line, kind, triggers: ['pino_action_card'], invalidCitations: [], text, message }
}

/** Split-card rule over the document's `<pino-action>` cards (no-op when there are none). */
function checkSplitCards(
  lines: readonly Line[],
  file: string,
  citedGates: boolean,
  nonGateSibling: boolean,
): { cards: number; violations: SignoffViolation[] } {
  const { cards, unclosed } = parseCards(lines)
  const out: SignoffViolation[] = unclosed.map(line =>
    cardViolation(
      file,
      line,
      'unclosed_card',
      '<pino-action',
      '<pino-action> card has no closing tag',
    ),
  )
  for (const c of cards.filter(c => c.signoff))
    for (const line of c.recommendedLines)
      out.push(
        cardViolation(
          file,
          line,
          'signoff_card_recommended',
          c.head,
          `sign-off <pino-action> card (line ${c.line}) must not carry a recommended option`,
        ),
      )
  if (cards.length === 0 || !citedGates) return { cards: cards.length, violations: out }
  const core = cards.filter(c => !c.signoff)
  if (!nonGateSibling && core.length === 0) return { cards: cards.length, violations: out }
  const first = cards[0]
  if (!core.some(c => c.recommendedLines.length > 0))
    out.push(
      cardViolation(
        file,
        first.line,
        'missing_core_card',
        first.head,
        'mixed sign-off / non-sign-off document needs a separate core <pino-action> card WITH a recommended option',
      ),
    )
  if (!cards.some(c => c.signoff))
    out.push(
      cardViolation(
        file,
        first.line,
        'missing_signoff_card',
        first.head,
        `document cites ${RULE_FILE}#1..#5 sign-off gates but no separate sign-off <pino-action> card (without recommended) covers them`,
      ),
    )
  return { cards: cards.length, violations: out }
}

function blueprintViolation(
  file: string,
  line: number,
  kind: SignoffViolationKind,
  text: string,
  message: string,
): SignoffViolation {
  const triggers: SignoffTrigger[] = ['blueprint_motivating_examples']
  return { file, line, kind, triggers, invalidCitations: [], text, message }
}

/** True when the lines hold a closed fenced code block with at least one non-blank body line. */
function hasClosedCodeBlock(lines: readonly Line[]): boolean {
  let body = false
  for (const l of lines) {
    if (l.fence === 'open') body = false
    else if (l.fence === 'body' && l.text.trim() !== '') body = true
    else if (l.fence === 'close' && body) return true
  }
  return false
}

/** Motivating-Examples-First rule (`--blueprint`): the blueprint opens with concrete BEFORE / AFTER examples. */
function checkMotivatingExamplesFirst(lines: readonly Line[], file: string): SignoffViolation[] {
  const levelOf = (l: Line): number => {
    const h = isFenced(l) ? null : HEADING.exec(l.text)
    return h ? h[1].length : 0
  }
  const first = lines.findIndex(l => levelOf(l) === 2)
  if (
    first < 0 ||
    !MOTIVATING_TITLE.test(stripInlineCode(HEADING.exec(lines[first].text)?.[2] ?? ''))
  )
    return [
      blueprintViolation(
        file,
        first < 0 ? 1 : first + 1,
        'missing_motivating_examples_first',
        first < 0 ? '(no ## heading)' : lines[first].text.trim(),
        'blueprint must open with `## Motivating Examples` as its first ## heading (before any jargon, ' +
          'architecture or move list); move or add that section to the top',
      ),
    ]
  const heading = lines[first]
  const end = lines.findIndex((l, i) => i > first && levelOf(l) >= 1 && levelOf(l) <= 2)
  const section = lines.slice(first + 1, end < 0 ? lines.length : end)
  const prose = section
    .filter(l => !isFenced(l) && levelOf(l) === 0)
    .map(l => stripInlineCode(l.text).trim())
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim()
  const all = [heading, ...section].map(l => l.text).join('\n')
  const out: SignoffViolation[] = []
  const at = (kind: SignoffViolationKind, message: string): void => {
    out.push(blueprintViolation(file, heading.index + 1, kind, heading.text.trim(), message))
  }
  if (prose.length < MIN_OPENING_PROSE)
    at(
      'missing_opening_prose',
      `Motivating Examples needs >= ${MIN_OPENING_PROSE} chars of plain-English prose outside code fences ` +
        `(found ${prose.length}); explain the problem and the fix in plain words before the jargon`,
    )
  const missing = [
    BEFORE_LABEL.test(all) ? '' : 'BEFORE',
    AFTER_LABEL.test(all) ? '' : 'AFTER',
  ].filter(Boolean)
  if (missing.length > 0)
    at(
      'missing_before_after_examples',
      `Motivating Examples lacks explicit ${missing.join(' and ')} label(s); label the current behavior BEFORE ` +
        'and the proposed behavior AFTER (heading, prose, or a comment inside the code fence)',
    )
  if (!hasClosedCodeBlock(section))
    at(
      'missing_code_example',
      'Motivating Examples needs a closed, non-empty fenced code block showing the concrete BEFORE / AFTER ' +
        'script or literal artifact',
    )
  return out
}

interface CliOptions {
  json: boolean
  stdin: boolean
  mode: LintMode
  files: string[]
}

class UsageError extends Error {}

const USAGE = `usage: node scripts/${TAG}.mts [--json] [--stdin] [--blueprint] [--help] <file.md> [file.md ...]
  Fails closed on sign-off gates lacking a ${RULE_FILE}#1..#5 citation and on <pino-action> cards that break
  the split-card rule (sign-off card never recommended; mixed documents need core + sign-off cards).
  --blueprint  also enforce Motivating Examples First (council-plan Step 4b on <blueprint.md>): the first ##
               heading must be "Motivating Examples", and that section needs >= ${MIN_OPENING_PROSE} chars of plain
               prose, explicit BEFORE and AFTER labels, and a fenced code block with the concrete example.
               Violations: missing_motivating_examples_first, missing_opening_prose,
               missing_before_after_examples, missing_code_example.
  Exit 0 = clean, 1 = violations, 2 = usage error / missing file.`

interface HelpRequest {
  help: true
}

function parseArgs(argv: readonly string[]): CliOptions | HelpRequest {
  const opts: CliOptions = { json: false, stdin: false, mode: 'report', files: [] }
  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') return { help: true }
    if (arg === '--json') opts.json = true
    else if (arg === '--stdin') opts.stdin = true
    else if (arg === '--blueprint') opts.mode = 'blueprint'
    else if (arg.startsWith('-')) throw new UsageError(`unknown flag: ${arg}`)
    else opts.files.push(arg)
  }
  if (!opts.stdin && opts.files.length === 0) throw new UsageError('no input files')
  return opts
}

function main(): void {
  let opts: CliOptions | HelpRequest
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n${USAGE}\n`)
    process.exit(2)
  }
  if ('help' in opts) {
    process.stdout.write(`${USAGE}\n`)
    process.exit(0)
  }
  const inputs: { label: string; text: string }[] = []
  for (const file of opts.files) {
    if (!existsSync(file) || !statSync(file).isFile()) {
      process.stderr.write(`${TAG}: no such file: ${file}\n`)
      process.exit(2)
    }
    inputs.push({ label: file, text: readFileSync(file, 'utf8') })
  }
  if (opts.stdin) inputs.push({ label: '<stdin>', text: readFileSync(0, 'utf8') })

  const reports = inputs.map(i => checkCouncilSignoffCitations(i.text, i.label, opts.mode))
  const violations = reports.flatMap(r => r.violations)
  const ok = violations.length === 0
  const gates = reports.reduce((n, r) => n + r.gates, 0)
  const cards = reports.reduce((n, r) => n + r.cards, 0)
  const cardNote = cards > 0 ? `; ${cards} <pino-action> card(s) follow the split-card rule` : ''
  const blueprintNote =
    opts.mode === 'blueprint' ? '; blueprint opens with Motivating Examples' : ''
  if (opts.json) {
    process.stdout.write(`${JSON.stringify({ ok, gates, files: reports, violations }, null, 2)}\n`)
  } else {
    for (const v of violations)
      process.stderr.write(
        `FAIL [${TAG}] ${v.file}:${v.line} ${v.kind}: ${v.message}\n  ${v.text}\n`,
      )
    if (ok)
      process.stdout.write(
        `${TAG}: OK ${gates} sign-off gate(s) across ${reports.length} file(s), all cite ${RULE_FILE}#1..#5${cardNote}${blueprintNote}\n`,
      )
    else
      process.stderr.write(
        `${TAG}: ${violations.length} violation(s) across ${gates} sign-off gate(s) and ${cards} <pino-action> card(s)\n`,
      )
  }
  process.exit(ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
