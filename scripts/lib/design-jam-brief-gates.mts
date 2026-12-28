/**
 * design-jam-brief-gates.mts — structural `/design-jam` gates for any brief whose heading cites a Design-Jam authority
 * (`` `DESIGN-JAM-<ID>: <opt>` ``, `designJamAuthority`). Wired into scripts/check-worker-brief.mjs (`lintWorkerBrief`
 * at dispatch time; the base-repo vacuity check runs against `lintDispatchJobs`' `repoRoot` (default: this checkout)
 * or the CLI's explicit `--repo-root`).
 *
 * The gates check markdown STRUCTURE of the brief (sections, fences, tables, artifact tokens), never the meaning of
 * the design. Each failure carries the exact text the author must add (`replacement`):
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
 *   DJ_PRODUCTION_CALLER_MISSING a Deliverable Check `must_exist` `export` / `member` rule on a `src/` file without a
 *                                paired `production_caller` / `member_caller` rule or a "`<name>`: non-runtime — <why>"
 *                                justification line (a new seam symbol can otherwise land with zero non-test callers)
 *   DJ_PRODUCTION_CALLER_SELF_FILE (every brief; lib/brief-self-file-caller.mts) a caller rule that can only reach
 *                                its own declaring `file` (the post-run caller search always skips that file)
 *   DJ_FP_REDTEAM_MISSING        a lease row touching a `scripts/kernel-manifest.json` file without a
 *                                `Pre-Code FP Red-Team` / `Adversarial FP Red-Team` heading carrying >= 3 concrete
 *                                list/table items (clean-twin bypass / seal cases). A brief with NO `Lease` heading
 *                                falls back to the Deliverable Check `must_exist` paths (`path` / `file` / non-default
 *                                `callerGlob`) and the `Caller Fan-Out Table` rows, so dropping the heading never
 *                                silently skips the gate
 *   DJ_E2E_CHAIN_TEST_MISSING    a scope path (lease rows, or the same no-`Lease` fallback) under a producer/consumer
 *                                seam dir (`SEAM_DIRS`) without an `End-to-End Chain Test` heading / line naming a
 *                                non-test `src/` / `worker/` producer entrypoint path (hand-built ledgers and
 *                                `() => []` adapter stubs name none), or a `--skip-e2e-chain <justification>` line
 *   DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING a scope path whose lowercase text carries a codec token (`CODEC_PATH_TOKENS`:
 *                                parser, classifier, hint predicate, route/spec converter) without a `Single-Source
 *                                Codec Audit` heading / line naming the authoritative helper reused or deleted in the
 *                                same stream (backticked symbol, or a path resolving to an existing src/scripts file)
 *   DJ_KERNEL_INPUT_HOST_CALLER_MISSING
 *                                a `must_exist` `export` / `member` rule on a `src/server/kernel/**` file whose paired
 *                                `production_caller` / `member_caller` rules exist but none is rooted under a host dir
 *                                (`HOST_CALLER_DIRS`), without a "`<name>`: kernel-internal-only — <why>" line
 *   DJ_FOLLOWUP_VETO_TRACE_MISSING / DJ_SERIALIZATION_ROUNDTRIP_MISSING  lib/brief-followup-and-roundtrip-gates.mts
 *   DELIVERABLE_VACUOUS_ON_BASE  (`vacuousDeliverableFinding`) every `must_exist` AND `must_not_exist` rule already
 *                                holds on the base checkout: the manifest pins nothing the stream ships
 *
 * Every brief (jam or not; `leaseBaselineFindings`):
 *
 *   LEASE_REGENERATED_BASELINE   a lease row naming a merge-regenerated shared manifest
 *                                (`MERGE_REGENERATED_SHARED_MANIFESTS`: the unwired baseline, the kernel
 *                                manifest) outside a ratchet/baseline stream: the merge train regenerates them
 *   DJ_POST_MERGE_TRAILER_DRIFT  a post-merge / R3-05 finding id (`POST_MERGE_FINDING_ID`) plus a `Fixes:` /
 *                                `Closes:` trailer line, with no canonical `Fixes-post-merge: <id>` line
 */
import { readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, matchesGlob } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_PRODUCTION_CALLER_GLOB,
  designJamAuthority,
  parseDeliverableCheck,
  staticRulesHoldOn,
  type DeliverableManifest,
} from './cutover-manifest-check.mts'

export const DESIGN_JAM_GATE_CODES = Object.freeze([
  'DJ_GATE0_EVIDENCE_MISSING',
  'DJ_HUB_AUDIT_MISSING',
  'DJ_INTERFACE_DIFF_MISSING',
  'DJ_CALLER_FANOUT_MISSING',
  'DJ_STREAM_CAP_UNJUSTIFIED',
  'DJ_FLASH_DX_RECEIPT_MISSING',
  'DJ_PRODUCTION_CALLER_MISSING',
  'DJ_PRODUCTION_CALLER_SELF_FILE',
  'DJ_FP_REDTEAM_MISSING',
  'DJ_KERNEL_INPUT_HOST_CALLER_MISSING',
  'DJ_E2E_CHAIN_TEST_MISSING',
  'DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING',
  'DJ_FOLLOWUP_VETO_TRACE_MISSING',
  'DJ_SERIALIZATION_ROUNDTRIP_MISSING',
  'DELIVERABLE_VACUOUS_ON_BASE',
  'LEASE_REGENERATED_BASELINE',
  'DJ_POST_MERGE_TRAILER_DRIFT',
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
  basenames: [
    'swarm-floor.ts',
    'case-file.ts',
    'case-doc.ts',
    'case-text.ts',
    'review-standard.ts',
    'prove-sdk-docs.ts',
  ],
  segments: ['prompts'],
})

export interface BriefLine {
  readonly n: number
  readonly text: string
  /** Inside a fenced code block (fence markers included): never a heading. */
  readonly fenced: boolean
  /** Info string of a line that OPENS a fence (`ts` for ```` ```ts ````), else null. */
  readonly opens: string | null
}

const FENCE = /^\s*(`{3,}|~{3,})\s*([^`\s]*)\s*$/

/** CommonMark-style fences: a bare marker of the same char and >= the opener's length closes the block. */
export function scanLines(brief: string): BriefLine[] {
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
export function sectionAfter(lines: readonly BriefLine[], start: number): BriefLine[] {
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

export function finding(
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
  out.push(...productionCallerFindings(lines, brief))
  out.push(...kernelHostCallerFindings(lines, brief))
  const scope = scopeTokens(lines, brief)
  const kernelLease = scope.find(touchesKernel)
  if (kernelLease !== undefined && !fpRedTeamPresent(lines))
    out.push(
      finding(
        'DJ_FP_REDTEAM_MISSING',
        1,
        `kernel lease ${kernelLease} without a Pre-Code FP Red-Team section`,
        `a "## Pre-Code FP Red-Team" (or "## Adversarial FP Red-Team") section listing >= ${FP_REDTEAM_MIN_ITEMS} ` +
          'concrete clean-twin bypass / seal cases (one list item or table row each)',
      ),
    )
  const seam = scope.find(touchesSeam)
  if (seam !== undefined && !e2eChainTestPresent(lines))
    out.push(
      finding(
        'DJ_E2E_CHAIN_TEST_MISSING',
        1,
        `producer/consumer seam path ${seam} without an End-to-End Chain Test naming a production producer`,
        'a "## End-to-End Chain Test" section (or "- End-to-End Chain Test: ..." line) naming the real production ' +
          'producer entrypoint the test drives (a non-test `src/...` / `worker/...` path, not a hand-built ledger ' +
          'or `() => []` stub), or a line "--skip-e2e-chain <why no producer/consumer chain changes>"',
      ),
    )
  const codec = scope.find(isCodecPath)
  if (codec !== undefined && !codecAuditPresent(lines))
    out.push(
      finding(
        'DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING',
        1,
        `codec/parser/classifier path ${codec} without a Single-Source Codec Audit line`,
        'a line "Single-Source Codec Audit: reuses `<authoritativeHelper>` (<path>)" or "... deletes `<oldHelper>` ' +
          'in this stream" naming the one authoritative helper',
      ),
    )
  return out
}

/** Producer/consumer seam dirs: a stream touching one must prove the real producer -> consumer chain end to end. */
const SEAM_DIRS = Object.freeze([
  'src/server/verify/',
  'src/server/boundary/',
  'src/server/kernel/',
  'src/domain/',
])

/** A scope path / dir / glob inside a seam dir, or a dir / glob whose literal root contains one. */
function touchesSeam(token: string): boolean {
  const root = token.split('*')[0]!
  const dirLike = root !== token || token.endsWith('/')
  return SEAM_DIRS.some(
    d => root.startsWith(d) || (dirLike && root.length > 0 && d.startsWith(root)),
  )
}

/** A non-test `src/` / `worker/` path token: a production producer entrypoint. */
const PRODUCTION_PATH = /(?:^|[^\w./-])(?:\.\/)?(?:src|worker)\/[\w./-]*\w/g

function namesProductionPath(text: string): boolean {
  return [...text.matchAll(PRODUCTION_PATH)].some(
    m => !/(?:\.test\.|\/tests?\/|\/__tests__\/)/.test(m[0]),
  )
}

/** A `--skip-<flag>` line carrying a written reason. */
function skipJustified(lines: readonly BriefLine[], flag: string): boolean {
  return lines.some(l => {
    const at = l.text.indexOf(`--skip-${flag}`)
    return !l.fenced && at >= 0 && /[A-Za-z]{3,}/.test(l.text.slice(at + flag.length + 7))
  })
}

/**
 * A labelled heading whose section (or a labelled prose / list line itself) satisfies `ok`. Fenced lines never count,
 * so a pasted example block cannot stand in for the stream's own section.
 */
export function labelledEvidence(
  lines: readonly BriefLine[],
  label: RegExp,
  ok: (text: string) => boolean,
): boolean {
  return lines.some((l, i) => {
    if (l.fenced || !label.test(l.text)) return false
    if (headingLevel(l) === 0) return ok(l.text)
    return sectionAfter(lines, i).some(r => !r.fenced && ok(r.text))
  })
}

function e2eChainTestPresent(lines: readonly BriefLine[]): boolean {
  return (
    skipJustified(lines, 'e2e-chain') ||
    labelledEvidence(lines, /\bend[\s-]to[\s-]end\s+chain\s+test\b/i, namesProductionPath)
  )
}

/** Lowercase scope-path tokens of a parser, classifier, hint predicate, or route/spec converter. */
const CODEC_PATH_TOKENS = Object.freeze([
  'codec',
  'parser',
  'classifier',
  'openapi',
  'route-ir',
  'hint',
])

function isCodecPath(token: string): boolean {
  const lower = token.toLowerCase()
  return CODEC_PATH_TOKENS.some(t => lower.includes(t))
}

/** The checkout this gate module lives in: helper paths resolve against it (no tree walk, one stat per token). */
const GATE_REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url))
const HELPER_ROOTS = Object.freeze(['src/', 'scripts/'])
/** A backticked exported-symbol name: `parseWidget`, `parseWidget()`, `Codec.decode`. */
const SYMBOL_NAME = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\(\))?$/
const BACKTICKED = /`([^`\s]+)`/g
const BARE_PATH = /[\w.-]*\/[\w./-]*\w/g

/** A repo path (optional `./` prefix, `:line` suffix) resolving to an existing file under `src/` or `scripts/`. */
function isExistingHelperPath(token: string): boolean {
  const path = token.replace(/^\.\//, '').replace(/:\d+(?::\d+)?$/, '')
  if (!HELPER_ROOTS.some(r => path.startsWith(r)) || path.split('/').includes('..')) return false
  try {
    return statSync(join(GATE_REPO_ROOT, path)).isFile()
  } catch (e) {
    if (
      (e as NodeJS.ErrnoException).code === 'ENOENT' ||
      (e as NodeJS.ErrnoException).code === 'ENOTDIR'
    )
      return false
    throw e
  }
}

/**
 * The authoritative helper is named: a backticked exported-symbol name, or a (backticked or bare) repo path that
 * resolves to an existing `src/` / `scripts/` file. Slash-joined prose ('N/A', 'and/or', 'reused/deleted') resolves
 * to no file and names nothing.
 */
function namesHelper(text: string): boolean {
  const ticked = [...text.matchAll(BACKTICKED)].map(m => m[1]!)
  if (ticked.some(t => SYMBOL_NAME.test(t) || isExistingHelperPath(t))) return true
  return [...text.replace(BACKTICKED, ' ').matchAll(BARE_PATH)].some(m =>
    isExistingHelperPath(m[0]),
  )
}

const REUSE_OR_DELETE = /\b(?:reus(?:e|es|ed|ing)|delet(?:e|es|ed|ing))\b/i

function codecAuditPresent(lines: readonly BriefLine[]): boolean {
  return labelledEvidence(
    lines,
    /\bsingle[\s-]source\s+codec\s+audit\b/i,
    t =>
      REUSE_OR_DELETE.test(t) &&
      namesHelper(t.replace(/^.*single[\s-]source\s+codec\s+audit\b/i, '')),
  )
}

/** A `src/` export / member a Deliverable Check `must_exist` declares, with the caller rule that pairs it. */
type DeclaredSymbol = {
  readonly label: string
  readonly file: string
  readonly name: string
  /** `callerGlob` of every paired `production_caller` / `member_caller` rule. */
  readonly callerGlobs: (m: DeliverableManifest) => string[]
}

function declaredSrcSymbols(m: DeliverableManifest): DeclaredSymbol[] {
  return m.must_exist.flatMap((r): DeclaredSymbol[] => {
    if (r.kind === 'export' && r.file.startsWith('src/'))
      return [
        {
          label: `export ${r.name} in ${r.file}`,
          file: r.file,
          name: r.name,
          callerGlobs: o =>
            o.must_exist.flatMap(c =>
              c.kind === 'production_caller' && c.file === r.file && c.export === r.name
                ? [c.callerGlob]
                : [],
            ),
        },
      ]
    if (r.kind === 'member' && r.file.startsWith('src/'))
      return [
        {
          label: `member ${r.container}.${r.name} in ${r.file}`,
          file: r.file,
          name: r.name,
          callerGlobs: o =>
            o.must_exist.flatMap(c =>
              c.kind === 'member_caller' &&
              c.file === r.file &&
              c.container === r.container &&
              c.name === r.name
                ? [c.callerGlob]
                : [],
            ),
        },
      ]
    return []
  })
}

/** A prose line naming `name` (whole token) and carrying `marker` followed by a written reason. */
export function markerJustified(
  lines: readonly BriefLine[],
  marker: RegExp,
  name: string,
): boolean {
  return lines.some(l => !l.fenced && marker.test(l.text) && l.text.split(/[^\w$]+/).includes(name))
}
export const NON_RUNTIME = /\bnon-runtime\b\W+[A-Za-z]{3,}/i
const KERNEL_INTERNAL_ONLY = /\bkernel-internal-only\b\W+[A-Za-z]{3,}/i

function productionCallerFindings(
  lines: readonly BriefLine[],
  brief: string,
): DesignJamGateFinding[] {
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present') return []
  return declaredSrcSymbols(parsed.manifest)
    .filter(
      s =>
        s.callerGlobs(parsed.manifest).length === 0 && !markerJustified(lines, NON_RUNTIME, s.name),
    )
    .map(s =>
      finding(
        'DJ_PRODUCTION_CALLER_MISSING',
        parsed.line,
        `${s.label} has no paired production_caller / member_caller rule`,
        `a must_exist {"kind":"production_caller",...} (export) or {"kind":"member_caller",...} (member) rule for ` +
          `${s.name}, or a line "\`${s.name}\`: non-runtime — <why no production caller>"`,
      ),
    )
}

const KERNEL_DIR = 'src/server/kernel/'
/** Host-side layers that feed the kernel its sealed inputs (a kernel-input symbol needs a caller rooted in one). */
const HOST_CALLER_DIRS = Object.freeze([
  'src/server/verify/',
  'src/server/boundary/',
  'src/server/runtime/',
  'src/server/engine/',
])

/** A `callerGlob` whose literal root lies inside a host dir (`src/**\/*.ts` spans the kernel too: not host-rooted). */
function hostRooted(glob: string): boolean {
  const g = glob.replace(/^\.\//, '')
  return HOST_CALLER_DIRS.some(d => g.startsWith(d))
}

/**
 * `DJ_KERNEL_INPUT_HOST_CALLER_MISSING`: a new `src/server/kernel/**` export / member whose paired caller rules
 * search only outside the host layers, so it can land read solely by the kernel itself. Unpaired symbols are owned by
 * DJ_PRODUCTION_CALLER_MISSING; a "`<name>`: kernel-internal-only — <why>" line opts a symbol out.
 */
function kernelHostCallerFindings(
  lines: readonly BriefLine[],
  brief: string,
): DesignJamGateFinding[] {
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present') return []
  return declaredSrcSymbols(parsed.manifest)
    .filter(s => s.file.replace(/^\.\//, '').startsWith(KERNEL_DIR))
    .flatMap(s => {
      const globs = s.callerGlobs(parsed.manifest)
      if (globs.length === 0 || globs.some(hostRooted)) return []
      if (markerJustified(lines, KERNEL_INTERNAL_ONLY, s.name)) return []
      return [
        finding(
          'DJ_KERNEL_INPUT_HOST_CALLER_MISSING',
          parsed.line,
          `${s.label}: caller rules [${globs.join(', ')}] reach no host dir (${HOST_CALLER_DIRS.join(', ')})`,
          `a paired caller rule for ${s.name} with "callerGlob" rooted under a host dir ` +
            `(e.g. "src/server/verify/**/*.ts"), or a line "\`${s.name}\`: kernel-internal-only — <why>"`,
        ),
      ]
    })
}

const LIST_ITEM = /^\s*(?:[-*+]\s|\d+[.)]\s)/
const LEASE_TOKEN = /[\w.@~$*/-]+/g

/** Path tokens of the list items / table rows under every `Lease` heading (prose lines never count). */
export function leaseTokens(lines: readonly BriefLine[]): string[] {
  return lines.flatMap((l, i) =>
    headingLevel(l) > 0 && /\blease\b/i.test(l.text)
      ? rowPathTokens(
          sectionAfter(lines, i).filter(r => !r.fenced && LIST_OR_TABLE_ROW.test(r.text)),
        )
      : [],
  )
}

function rowPathTokens(rows: readonly BriefLine[]): string[] {
  return rows
    .flatMap(r => (r.text.match(LEASE_TOKEN) ?? []).filter(t => t.includes('/')))
    .map(t => t.replace(/^\.\//, '').replace(/[.]+$/, ''))
}

/**
 * Paths whose kernel / seam / codec overlap decides DJ_FP_REDTEAM_MISSING, DJ_E2E_CHAIN_TEST_MISSING and
 * DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING: the `Lease` rows, or (no `Lease` heading at all) the
 * Deliverable Check `must_exist` paths plus the `Caller Fan-Out Table` rows. The parser-filled default `callerGlob`
 * (`src/**\/*.ts`) names no stream path and is skipped.
 */
export function scopeTokens(lines: readonly BriefLine[], brief: string): string[] {
  if (lines.some(l => headingLevel(l) > 0 && /\blease\b/i.test(l.text))) return leaseTokens(lines)
  const parsed = parseDeliverableCheck(brief)
  const manifestPaths =
    parsed.kind === 'present'
      ? parsed.manifest.must_exist.flatMap(r => {
          if (r.kind === 'file') return [r.path]
          if (r.kind === 'export' || r.kind === 'member') return [r.file]
          return r.callerGlob === DEFAULT_PRODUCTION_CALLER_GLOB ? [r.file] : [r.file, r.callerGlob]
        })
      : []
  const fanOut = lines.flatMap((l, i) =>
    !l.fenced && /\bcaller\s+fan[\s-]?out\s+table\b/i.test(l.text)
      ? rowPathTokens(
          sectionAfter(lines, i).filter(r => !r.fenced && r.text.trim().startsWith('|')),
        )
      : [],
  )
  return [...manifestPaths, ...fanOut].map(t => t.replace(/^\.\//, ''))
}

let kernelFiles: readonly string[] | null = null

/** `scripts/kernel-manifest.json` `files` (generated kernel lane registry), read once; a missing file throws. */
function kernelManifestFiles(): readonly string[] {
  kernelFiles ??= (
    JSON.parse(readFileSync(new URL('../kernel-manifest.json', import.meta.url), 'utf8')) as {
      files: string[]
    }
  ).files
  return kernelFiles
}

/** A lease path / directory / glob covering >= 1 kernel-manifest file. */
function touchesKernel(token: string): boolean {
  const dir = `${token.replace(/\/+$/, '')}/`
  return kernelManifestFiles().some(
    f => f === token || f.startsWith(dir) || (token.includes('*') && matchesGlob(f, token)),
  )
}

/** Design-Jam Step 2.5: concrete clean-twin bypass / seal counterexamples a kernel stream lists before coding. */
const FP_REDTEAM_MIN_ITEMS = 3

/** A `Pre-Code FP Red-Team` / `Adversarial FP Red-Team` heading followed by >= 3 concrete list items / table rows. */
function fpRedTeamPresent(lines: readonly BriefLine[]): boolean {
  return lines.some((l, i) => {
    if (headingLevel(l) === 0 || !/\b(?:pre-code|adversarial)\s+FP\s+red[\s-]?team\b/i.test(l.text))
      return false
    const section = sectionAfter(lines, i).filter(r => !r.fenced)
    const tableRows = section.filter(r => r.text.trim().startsWith('|'))
    const items = [
      ...section.filter(r => LIST_ITEM.test(r.text)),
      // A table's first row is its header and the separator row is markup.
      ...tableRows.slice(1).filter(r => !TABLE_SEPARATOR.test(r.text)),
    ]
    return items.filter(r => isConcreteItem(r.text)).length >= FP_REDTEAM_MIN_ITEMS
  })
}

/** A list item / table row carrying words beyond its markup, not a bare placeholder (`TBD`, `TODO`, `N/A`). */
export function isConcreteItem(text: string): boolean {
  const body = text
    .replace(LIST_ITEM, '')
    .replace(/[|`*_]/g, ' ')
    .trim()
  return /[A-Za-z]{3,}/.test(body) && !/^(?:TBD|TODO|N\/?A|None)\b/i.test(body)
}

const RATCHET_STREAM = /(?:^|-)(?:ratchet|baseline)(?:-|$)/i
const RATCHET_MARKER = /^\s*(?:ratchet|baseline)\s+stream\s*:\s*\S/i

let regeneratedManifest: ((path: string) => boolean) | null = null

/** `isMergeRegeneratedManifest` (dispatch-lease-rules.mts, the one registry), loaded only when a lease names JSON. */
function isRegeneratedManifest(path: string): boolean {
  regeneratedManifest ??= (
    createRequire(import.meta.url)(
      './dispatch-lease-rules.mts',
    ) as typeof import('./dispatch-lease-rules.mts')
  ).isMergeRegeneratedManifest
  return regeneratedManifest(path)
}

/**
 * `LEASE_REGENERATED_BASELINE`: lease rows naming a merge-regenerated shared manifest. Exempt: a ratchet/baseline
 * stream (`stream` slug segment `ratchet` / `baseline`, or a "Ratchet stream: <why>" / "Baseline stream: <why>" line).
 */
export function leaseBaselineFindings(brief: string, stream: string): DesignJamGateFinding[] {
  const lines = scanLines(brief)
  const drift = postMergeTrailerDrift(lines)
  if (RATCHET_STREAM.test(stream) || lines.some(l => !l.fenced && RATCHET_MARKER.test(l.text)))
    return drift
  const named = leaseTokens(lines).filter(t => t.endsWith('.json') && isRegeneratedManifest(t))
  const regenerated = [...new Set(named)].map(path => ({
    id: 'LEASE_REGENERATED_BASELINE' as const,
    line: 1,
    matched: `lease names ${path}`,
    replacement:
      `drop ${path} from the lease (the merge train regenerates it on the composed tip), or mark a dedicated ` +
      'ratchet stream ("Ratchet stream: <why>" / a `-ratchet-` / `-baseline-` stream slug)',
    rationale:
      'Merge-regenerated baselines are reconciled by the merge train; a worker lease on one serializes unrelated ' +
      'lanes and its hand edit is overwritten on landing.',
  }))
  return [...regenerated, ...drift]
}

/** A post-merge review row id (`pmr-<hex>`) or an R3-05 kernel-review P0 id. */
const POST_MERGE_FINDING_ID = /\b(?:pmr-[0-9a-f]{8,}|kernel-r305-[\w-]+-p0-[0-9a-f]{6,})\b/g
const GENERIC_CLOSE_TRAILER = /\b(?:Fixes|Closes):/
const CANONICAL_TRAILER = /\bFixes-post-merge:/

/**
 * `DJ_POST_MERGE_TRAILER_DRIFT` (every brief, ratchet streams too): a brief citing a post-merge / R3-05 finding id
 * whose close-out trailer is a generic `Fixes:` / `Closes:` line and no `Fixes-post-merge:` line anywhere; the
 * post-merge ledger only settles a finding on the canonical trailer. Fenced lines count (commit-message templates).
 */
function postMergeTrailerDrift(lines: readonly BriefLine[]): DesignJamGateFinding[] {
  if (lines.some(l => CANONICAL_TRAILER.test(l.text))) return []
  const ids = [...new Set(lines.flatMap(l => l.text.match(POST_MERGE_FINDING_ID) ?? []))]
  const trailer = lines.find(l => GENERIC_CLOSE_TRAILER.test(l.text))
  if (ids.length === 0 || trailer === undefined) return []
  const own = trailer.text.match(POST_MERGE_FINDING_ID) ?? []
  const target = own.length > 0 ? own : ids
  return [
    {
      ...finding(
        'DJ_POST_MERGE_TRAILER_DRIFT',
        trailer.n,
        trailer.text.trim(),
        target.map(id => `Fixes-post-merge: ${id}`).join('\n'),
      ),
      rationale:
        'The post-merge review ledger closes a finding only on a `Fixes-post-merge: <id>` trailer; a generic ' +
        '`Fixes:` / `Closes:` line lands the fix while the finding stays open and blocks release cuts.',
    },
  ]
}

/**
 * `DELIVERABLE_VACUOUS_ON_BASE`: a Design-Jam brief whose `## Deliverable Check` already passes on `repoRoot` (the
 * base checkout) as a whole: every `must_exist` AND `must_not_exist` rule holds there, so the manifest pins nothing
 * the stream ships. Synchronous (the dispatch lint is). `exit_commands` are never run at lint time: a manifest that
 * carries any is left to them (a behavioral pin the static rules cannot see). Null when the brief is not a jam brief
 * or its manifest is absent/invalid (the schema findings own those).
 */
export function vacuousDeliverableFinding(
  brief: string,
  repoRoot: string,
): DesignJamGateFinding | null {
  if (designJamAuthority(brief) === null) return null
  const parsed = parseDeliverableCheck(brief)
  if (parsed.kind !== 'present' || parsed.manifest.exit_commands.length > 0) return null
  if (!staticRulesHoldOn(parsed.manifest, repoRoot)) return null
  const { must_exist, must_not_exist } = parsed.manifest
  return {
    ...finding(
      'DELIVERABLE_VACUOUS_ON_BASE',
      parsed.line,
      `all ${must_exist.length} must_exist and ${must_not_exist.length} must_not_exist rule(s) already pass on ${repoRoot}`,
      'a must_exist rule for a file/export/production_caller this stream adds, or a must_not_exist rule for a ' +
        'symbol/file this stream deletes (fails on base)',
    ),
    rationale:
      'A Deliverable Check that already passes on the base checkout cannot tell a finished stream from an empty one.',
  }
}
