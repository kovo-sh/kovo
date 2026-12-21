/**
 * brief-followup-and-roundtrip-gates.mts — two structural `/design-jam` brief gates (Design-Jam briefs only, wired
 * into scripts/check-worker-brief.mjs `lintWorkerBrief`):
 *
 *   DJ_FOLLOWUP_VETO_TRACE_MISSING     a follow-up / gap-closure brief (stream slug segment `f<N>`, or a follow-up /
 *                                      gap-closure / remediation heading) that mentions a loopback test/TP without a
 *                                      `Terminal veto chain` heading / line citing a `src/server/<file>:<line>` ref,
 *                                      or a `--partial-followup <why>` / `Partial follow-up: <why>` line
 *   DJ_SERIALIZATION_ROUNDTRIP_MISSING a scope path (lease rows, or the no-`Lease` fallback) naming a persisted
 *                                      session / sidecar / persist / manifest module without a `round-trip test`
 *                                      heading / line naming a `tests/` file, or a `--skip-roundtrip <why>` line
 *
 * Both check markdown structure only (headings, labelled lines, path tokens), never the design's meaning.
 */
import { designJamAuthority } from './cutover-manifest-check.mts'
import {
  finding,
  labelledEvidence,
  scanLines,
  scopeTokens,
  type BriefLine,
  type DesignJamGateFinding,
} from './design-jam-brief-gates.mts'

const FOLLOWUP_STREAM = /(?:^|-)f\d+[a-z]?(?:-|$)/i
const FOLLOWUP_HEADING = /\b(?:follow[\s-]?up|gap[\s-]?closure|remediation)\b/i
const LOOPBACK = /\bloopback\b/i
const VETO_LABEL = /\bterminal\s+veto\s+chain\b/i
const SRC_SERVER_REF = /src\/server\/[\w./-]+:\d+/
const PARTIAL_OPT_OUT = /--partial-followup\s+\S|\bpartial\s+follow[\s-]?up\s*:\s*[A-Za-z]{3,}/i

const PERSISTED_PATH = /(?:session|sidecar|persist|manifest)[\w.-]*\.m?[jt]s$/i
const ROUNDTRIP_LABEL = /\b(?:write[\s->→]+read\s+)?round[\s-]?trip\s+test\b/i
const TEST_PATH = /tests\/[\w./-]+\.(?:test|spec)\.m?[jt]s/
const ROUNDTRIP_OPT_OUT = /--skip-roundtrip\s+[A-Za-z]{3,}/i

const isHeading = (l: BriefLine): boolean => !l.fenced && /^#{1,6}\s/.test(l.text)
const cites =
  (re: RegExp) =>
  (text: string): boolean =>
    re.test(text)

const optedOut = (lines: readonly BriefLine[], marker: RegExp): boolean =>
  lines.some(l => !l.fenced && marker.test(l.text))

function vetoTraceFinding(lines: readonly BriefLine[], stream: string): DesignJamGateFinding[] {
  const followUp =
    FOLLOWUP_STREAM.test(stream) || lines.some(l => isHeading(l) && FOLLOWUP_HEADING.test(l.text))
  const loopback = lines.find(l => !l.fenced && LOOPBACK.test(l.text))
  if (!followUp || loopback === undefined) return []
  if (
    labelledEvidence(lines, VETO_LABEL, cites(SRC_SERVER_REF)) ||
    optedOut(lines, PARTIAL_OPT_OUT)
  )
    return []
  return [
    {
      ...finding(
        'DJ_FOLLOWUP_VETO_TRACE_MISSING',
        loopback.n,
        'follow-up brief cites a loopback test/TP but no terminal veto chain',
        'a "## Terminal veto chain" section tracing the full confirmation pipeline to its terminal veto ' +
          '(`src/server/<file>:<line>`), or a line "--partial-followup <why>" / "Partial follow-up: <why>"',
      ),
      rationale:
        'A follow-up that greens one loopback hop while a later pipeline veto still rejects the TP ships a ' +
        'no-op fix; the brief must name the terminal veto it clears, or say it is partial.',
    },
  ]
}

function roundtripFinding(lines: readonly BriefLine[], brief: string): DesignJamGateFinding[] {
  const persisted = [
    ...new Set(
      scopeTokens(lines, brief).filter(
        t =>
          PERSISTED_PATH.test(t) && !t.startsWith('tests/') && t !== 'scripts/kernel-manifest.json',
      ),
    ),
  ]
  if (persisted.length === 0) return []
  if (
    labelledEvidence(lines, ROUNDTRIP_LABEL, cites(TEST_PATH)) ||
    optedOut(lines, ROUNDTRIP_OPT_OUT)
  )
    return []
  return [
    {
      ...finding(
        'DJ_SERIALIZATION_ROUNDTRIP_MISSING',
        1,
        `scope touches persisted state ${persisted.join(', ')} without a round-trip test`,
        'a "## Write→read round-trip test" section naming a `tests/<name>.test.ts` file that writes the ' +
          'persisted state then reads it back, or a line "--skip-roundtrip <reason>"',
      ),
      rationale:
        'A persisted session / sidecar / manifest field that is written but never read back (or read with a ' +
        'different codec) silently drops state across restarts; only a write-then-read test pins it.',
    },
  ]
}

/** `DJ_FOLLOWUP_VETO_TRACE_MISSING` + `DJ_SERIALIZATION_ROUNDTRIP_MISSING` findings (empty for non-jam briefs). */
export function followupAndRoundtripFindings(
  brief: string,
  stream: string,
): DesignJamGateFinding[] {
  if (designJamAuthority(brief) === null) return []
  const lines = scanLines(brief)
  return [...vetoTraceFinding(lines, stream), ...roundtripFinding(lines, brief)]
}
