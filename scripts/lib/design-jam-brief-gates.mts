/**
 * design-jam-brief-gates.mts — structural `/design-jam` gates for any brief whose heading cites a Design-Jam authority
 * (`` `DESIGN-JAM-<ID>: <opt>` ``, `designJamAuthority`). Wired into scripts/check-worker-brief.mjs (`lintWorkerBrief`
 * at dispatch time; the base-repo vacuity check runs only under the CLI's explicit `--repo-root`).
 *
 * The gates check markdown STRUCTURE of the brief (sections, fences, tables, artifact tokens), never the meaning of
 * the design. Each failure carries the exact text the author must add (`replacement`):
 *
 *   DJ_GATE0_EVIDENCE_MISSING    a `Gate 0` heading whose section cites a raw evidence anchor (UUID, git SHA,
 *                                `KIS` row id, or cassette path/id)
 *   DJ_HUB_AUDIT_MISSING         inside Gate 0: a `>700`-line hub-file audit line followed by a list/table of hub
 *                                file paths, or an explicit `None`
 *   DJ_INTERFACE_DIFF_MISSING    a non-empty fenced ```ts / ```typescript / ```diff block
 *   DJ_CALLER_FANOUT_MISSING     a `Caller Fan-Out Table` label followed (before the next heading) by a markdown table
 *   DJ_STREAM_CAP_UNJUSTIFIED    > 4 streams (`## Stream …` headings, or table rows under a `Streams` / `PR plan`
 *                                heading) without a line carrying both "stream" and "justification"
 *   DJ_FLASH_DX_RECEIPT_MISSING  an LLM-facing path token (`LLM_FACING_PATH_MARKERS`) without a `flash-dx-eval`
 *                                baseline/receipt line or a `--skip-flash-dx-eval <justification>` line
 *   DELIVERABLE_VACUOUS_ON_BASE  (`vacuousDeliverableFinding`) `must_not_exist` is empty and every `must_exist` rule
 *                                already holds on the base checkout: the manifest pins nothing the stream ships
 */
import {
  designJamAuthority,
  evaluateDeliverableCheck,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'

export const DESIGN_JAM_GATE_CODES = Object.freeze([
  'DJ_GATE0_EVIDENCE_MISSING',
  'DJ_HUB_AUDIT_MISSING',
  'DJ_INTERFACE_DIFF_MISSING',
  'DJ_CALLER_FANOUT_MISSING',
  'DJ_STREAM_CAP_UNJUSTIFIED',
  'DJ_FLASH_DX_RECEIPT_MISSING',
  'DELIVERABLE_VACUOUS_ON_BASE',
] as const)
export type DesignJamGateCode = (typeof DESIGN_JAM_GATE_CODES)[number]

export interface DesignJamGateFinding {
  readonly id: DesignJamGateCode
  readonly line: number
  readonly matched: string
  readonly replacement: string
  readonly rationale: string
}

/** The `/design-jam` stream default: more than this many streams needs a written justification. */
const STREAM_CAP = 4 // kovo-cap: render:lane=design-jam-brief-lint (/design-jam SKILL default; a written justification overrides)

/** Lease path markers of LLM-visible surfaces (SDK, case file, SDK docs, error cards, prompts). */
const LLM_FACING_PATH_MARKERS = Object.freeze({
  substrings: ['kovo-sdk-'],
  basenames: ['swarm-floor.ts', 'case-file.ts', 'prove-sdk-docs.ts'],
  segments: ['prompts'],
})

interface BriefLine {
  readonly n: number
  readonly text: string
  /** Inside a fenced code block (fence markers included): never a heading. */
  readonly fenced: boolean
  /** Info string of a line that OPENS a fence (`ts` for ```` ```ts ````), else null. */
  readonly opens: string | null
}

const FENCE = /^\s*(`{3,}|~{3,})\s*([^`\s]*)\s*$/

/** CommonMark-style fences: a bare marker of the same char and >= the opener's length closes the block. */
function scanLines(brief: string): BriefLine[] {
  let fence: string | null = null
  return brief.split(/\r?\n/).map((text, i) => {
    const m = FENCE.exec(text)
    if (fence === null) {
      if (m === null) return { n: i + 1, text, fenced: false, opens: null }
      fence = m[1]!
      return { n: i + 1, text, fenced: true, opens: m[2]!.toLowerCase() }
    }
    if (m !== null && m[2] === '' && m[1]![0] === fence[0] && m[1]!.length >= fence.length)
      fence = null
    return { n: i + 1, text, fenced: true, opens: null }
  })
}

function headingLevel(l: BriefLine): number {
  return l.fenced ? 0 : (/^(#{1,6})\s/.exec(l.text)?.[1]?.length ?? 0)
}

/** Lines after `lines[start]` up to the next heading (of level <= the start heading's, or any heading for prose). */
function sectionAfter(lines: readonly BriefLine[], start: number): BriefLine[] {
  const level = headingLevel(lines[start]!) || 6
  const out: BriefLine[] = []
  for (const l of lines.slice(start + 1)) {
    const h = headingLevel(l)
    if (h > 0 && h <= level) break
    out.push(l)
  }
  return out
}

const UUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i
const GIT_SHA = /\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b/
const KIS_ROW = /\bKIS\b.*\d/
const CASSETTE = /[\w./-]*cassette[\w./-]*[./-][\w./-]*\w/i
const PATH_TOKEN = /[\w.-]*\/[\w./-]*\w|\b[\w-]+\.(?:m?[jt]s|tsx?|json|sh|py|md)\b/
const LIST_OR_TABLE_ROW = /^\s*(?:[-*+]\s|\d+[.)]\s|\|)/
const TABLE_SEPARATOR = /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?\s*$/

function finding(
  id: DesignJamGateCode,
  line: number,
  matched: string,
  replacement: string,
): DesignJamGateFinding {
  return {
    id,
    line,
    matched,
    replacement,
    rationale:
      'Design-Jam briefs carry the full /design-jam packet (.agents/room-skills/design-jam/SKILL.md Gate 0 + ' +
      'Executable Design Packet) so an incomplete jam never dispatches.',
  }
}

function gate0Findings(lines: readonly BriefLine[]): DesignJamGateFinding[] {
  const head = lines.findIndex(l => headingLevel(l) > 0 && /\bGate\s*0\b/i.test(l.text))
  const evidenceFix =
    'a "## Gate 0" section citing a raw evidence anchor (KIS row id, cassette id/path, run UUID or git SHA)'
  const hubFix =
    'a Gate 0 line "Hub files (>700 lines): None" or ">700-line hub files:" followed by a list/table of paths'
  if (head < 0) {
    return [
      finding('DJ_GATE0_EVIDENCE_MISSING', 1, 'no "Gate 0" heading', evidenceFix),
      finding('DJ_HUB_AUDIT_MISSING', 1, 'no "Gate 0" heading', hubFix),
    ]
  }
  const body = sectionAfter(lines, head)
  const at = lines[head]!.n
  const out: DesignJamGateFinding[] = []
  const evidence = [UUID, GIT_SHA, KIS_ROW, CASSETTE]
  if (!body.some(l => evidence.some(re => re.test(l.text))))
    out.push(
      finding('DJ_GATE0_EVIDENCE_MISSING', at, 'Gate 0 cites no raw evidence anchor', evidenceFix),
    )
  if (!hubAuditPresent(body))
    out.push(finding('DJ_HUB_AUDIT_MISSING', at, 'Gate 0 has no >700-line hub-file audit', hubFix))
  return out
}

/** A `>700` audit line that says `None`, or is followed by list/table rows naming a path (or `None`). */
function hubAuditPresent(body: readonly BriefLine[]): boolean {
  return body.some((l, i) => {
    if (!/>\s*700\b/.test(l.text)) return false
    if (/\bNone\b/.test(l.text)) return true
    let j = i + 1
    if (body[j]?.text.trim() === '') j++
    for (; j < body.length && LIST_OR_TABLE_ROW.test(body[j]!.text); j++) {
      if (PATH_TOKEN.test(body[j]!.text) || /\bNone\b/.test(body[j]!.text)) return true
    }
    return false
  })
}

function interfaceDiffPresent(lines: readonly BriefLine[]): boolean {
  return lines.some(
    (l, i) =>
      (l.opens === 'ts' || l.opens === 'typescript' || l.opens === 'diff') &&
      (lines[i + 1]?.fenced ?? false) &&
      FENCE.exec(lines[i + 1]!.text) === null,
  )
}

function hasTable(section: readonly BriefLine[]): boolean {
  return section.some(
    (l, i) =>
      i > 0 &&
      TABLE_SEPARATOR.test(l.text) &&
      section[i - 1]!.text.includes('|') &&
      (section[i + 1]?.text.trim().startsWith('|') ?? false),
  )
}

function callerFanOutPresent(lines: readonly BriefLine[]): boolean {
  return lines.some(
    (l, i) =>
      !l.fenced &&
      /\bcaller\s+fan[\s-]?out\s+table\b/i.test(l.text) &&
      hasTable(sectionAfter(lines, i)),
  )
}

function streamCount(lines: readonly BriefLine[]): number {
  const headed = lines.filter(l => headingLevel(l) >= 2 && /^#+\s+Stream\b/i.test(l.text)).length
  let tabled = 0
  lines.forEach((l, i) => {
    if (headingLevel(l) === 0 || !/\b(?:streams|PR\s+plan)\b/i.test(l.text)) return
    const rows = sectionAfter(lines, i).filter(r => !r.fenced && r.text.trim().startsWith('|'))
    tabled = Math.max(tabled, rows.filter(r => !TABLE_SEPARATOR.test(r.text)).length - 1)
  })
  return Math.max(headed, tabled)
}

function streamCapJustified(lines: readonly BriefLine[]): boolean {
  return lines.some(l => !l.fenced && /\bstreams?\b/i.test(l.text) && /\bjustif/i.test(l.text))
}

function pathTokens(brief: string): string[] {
  return (brief.match(/[\w.@~$/-]+/g) ?? []).filter(
    t => t.includes('/') || t.includes('.') || t.includes('kovo-sdk-'),
  )
}

function isLlmFacingPath(token: string): boolean {
  const segments = token.split('/')
  return (
    LLM_FACING_PATH_MARKERS.substrings.some(s => token.includes(s)) ||
    LLM_FACING_PATH_MARKERS.basenames.includes(segments.at(-1) ?? '') ||
    (segments.length > 1 && LLM_FACING_PATH_MARKERS.segments.some(s => segments.includes(s)))
  )
}

function flashDxReceiptPresent(lines: readonly BriefLine[]): boolean {
  return lines.some(l => {
    const skip = /--skip-flash-dx-eval\b(.*)$/.exec(l.text)
    if (skip) return /[A-Za-z]{3,}/.test(skip[1]!)
    return /\bflash-dx-eval\b/.test(l.text) && /\b(?:baseline|receipt)\b/i.test(l.text)
  })
}

/** Structural `/design-jam` gate findings (empty when the brief cites no Design-Jam authority heading). */
export function designJamGateFindings(brief: string): DesignJamGateFinding[] {
  if (designJamAuthority(brief) === null) return []
  const lines = scanLines(brief)
  const out = gate0Findings(lines)
  if (!interfaceDiffPresent(lines))
    out.push(
      finding(
        'DJ_INTERFACE_DIFF_MISSING',
        1,
        'no fenced ```ts / ```diff block',
        'a fenced ```ts (or ```diff) block with the exact interface/signature delta',
      ),
    )
  if (!callerFanOutPresent(lines))
    out.push(
      finding(
        'DJ_CALLER_FANOUT_MISSING',
        1,
        'no "Caller Fan-Out Table" heading followed by a markdown table',
        'a "## Caller Fan-Out Table" heading followed by a | caller | file | stream | table',
      ),
    )
  const streams = streamCount(lines)
  if (streams > STREAM_CAP && !streamCapJustified(lines))
    out.push(
      finding(
        'DJ_STREAM_CAP_UNJUSTIFIED',
        1,
        `${streams} streams (> ${STREAM_CAP}) without a written justification`,
        `a line "Stream cap justification (>${STREAM_CAP} streams): <why one fewer stream cannot work>"`,
      ),
    )
  const llmFacing = pathTokens(brief).find(isLlmFacingPath)
  if (llmFacing !== undefined && !flashDxReceiptPresent(lines))
    out.push(
      finding(
        'DJ_FLASH_DX_RECEIPT_MISSING',
        1,
        `LLM-facing path ${llmFacing} without a flash-dx-eval receipt`,
        'a line citing the pre-coding `node scripts/flash-dx-eval.mts` baseline receipt, or ' +
          '"--skip-flash-dx-eval: <why no LLM-visible surface changes>"',
      ),
    )
  return out
}

/**
 * `DELIVERABLE_VACUOUS_ON_BASE`: a Design-Jam brief whose `## Deliverable Check` has an empty `must_not_exist` and
 * whose every `must_exist` rule already holds on `repoRoot` (the base checkout) pins nothing the stream ships.
 * Null when the brief is not a jam brief or its manifest is absent/invalid (the schema findings own those).
 */
export async function vacuousDeliverableFinding(
  brief: string,
  repoRoot: string,
): Promise<DesignJamGateFinding | null> {
  if (designJamAuthority(brief) === null) return null
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present' || parsed.manifest.must_not_exist.length > 0) return null
  const staticRules = {
    must_exist: parsed.manifest.must_exist,
    must_not_exist: [],
    exit_commands: [],
  }
  const failures = await evaluateDeliverableCheck(staticRules, repoRoot)
  if (failures.length > 0) return null
  return {
    ...finding(
      'DELIVERABLE_VACUOUS_ON_BASE',
      parsed.line,
      `all ${parsed.manifest.must_exist.length} must_exist rule(s) already pass on ${repoRoot} and must_not_exist is empty`,
      'a must_exist rule for a file/export/production_caller this stream adds (fails on base), or a must_not_exist rule',
    ),
    rationale:
      'A Deliverable Check that already passes on the base checkout cannot tell a finished stream from an empty one.',
  }
}
