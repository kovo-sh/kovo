/**
 * Line-level typecheck / static-check blame for a red merge-batch gate: a gate whose every FAIL phase is `typecheck`
 * or a `static: <check>` lane names its culprits in the log itself (`path(line,col): error TSnnnn` / `path:line`), so
 * the train ejects exactly their owners and re-gates the rest together (merge-batch-solo-fanout `runBlameEjection`)
 * instead of gating every member solo. A red re-gate is read the same way, round after round.
 *
 *   - `gateFindings`: the failed phases' findings, each from that phase's full `== <step>` section (never the truncated
 *     phase tail): tsc diagnostics through `tscErrorFiles`, static checks through their `path:line` /
 *     `path(line,col)` positions. Fail closed (`unparsable`): a phase without its section, a section naming no
 *     position, an absolute / `..` path. Any other failed phase (fast tests, unwired, ...) or an INFRA fault is `other`.
 *   - `lineOwnership`: each finding -> ONE member via merge-batch-static-findings-blame `lineEvidence` (the member
 *     whose own hunk / blamed commit covers the cited line; touching the file is never enough, even as its sole
 *     toucher), then `planOpusEjection` ejects exactly those owners. A finding whose line evidence names 0 or 2+
 *     members is `unnamed`, as are an owner set covering the whole group and a carried owner: the caller
 *     (merge-batch-static-attribution) then re-runs the failed checks on base + each member alone.
 * The green re-gate of the rest is the proof of a first-round owner; after a red one every owner gates on its own.
 */
import { isAbsolute } from 'node:path'
import {
  planOpusEjection,
  type EjectOwners,
  type Finding,
  type GitRunner,
  type OwnedBranch,
  type TestOwnership,
} from './merge-batch-blame.mts'
import { lineEvidence, type LineEvidence } from './merge-batch-static-findings-blame.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { tscErrorFiles } from './merge-train-claim-typecheck.mts'

/** worker-gate.sh `phase_record` label of the typecheck phase (its `step` header is the same text). */
const TYPECHECK_PHASE = 'typecheck'
/** worker-gate.sh static-lane `phase_record` label prefix; the lane's `step` header is the label without it. */
const STATIC_PHASE_PREFIX = 'static: '
/** A static check's position: an extension-bearing path, then `:<line>` or `(<line>,<col>)`. */
const STATIC_POSITION_RE =
  /(?<![\w@./-])((?:\.{1,2}\/|\/)?(?:[\w@.-]+\/)*[\w@-][\w@.-]*\.[A-Za-z]\w*)(?::(\d+)\b|\((\d+),\d+\))/g

/** One cited position of a failed typecheck / static phase. */
export interface GateFinding extends Finding {
  readonly file: string
  readonly line: number
  readonly phase: string
}

export type GateFindings =
  | {
      readonly kind: 'findings'
      readonly phases: readonly string[]
      readonly findings: readonly GateFinding[]
    }
  | {
      readonly kind: 'unparsable'
      readonly phases: readonly string[]
      readonly reason: string
    }
  | { readonly kind: 'other'; readonly reason: string }

type Positions =
  | { readonly kind: 'at'; readonly at: ReadonlyArray<{ file: string; line: number }> }
  | { readonly kind: 'unparsable'; readonly reason: string }

const short = (sha: string) => sha.slice(0, 12)
const unique = (xs: readonly string[]) => [...new Set(xs)]

/** The last full `== <header>` step section of a gate log (up to the next step header), or null. */
function gateSection(gateLog: string, header: string): string | null {
  const log = `\n${gateLog}` // a log opening on the section header still has its leading newline
  const head = `\n== ${header}\n`
  const at = log.lastIndexOf(head)
  if (at < 0) return null
  const end = log.indexOf('\n== ', at + head.length - 1)
  return log.slice(at + head.length, end < 0 ? undefined : end)
}

/** Every `path:line` / `path(line,col)` a static check printed; none, or one outside the repo, is unparsable. */
function staticPositions(section: string): Positions {
  const at: Array<{ file: string; line: number }> = []
  for (const m of section.matchAll(STATIC_POSITION_RE)) {
    const file = m[1]!.replace(/^\.\//, '')
    if (isAbsolute(file) || file.split('/').includes('..'))
      return { kind: 'unparsable', reason: `position outside the repo: ${file}` }
    at.push({ file, line: Number(m[2] ?? m[3]) })
  }
  return at.length ? { kind: 'at', at } : { kind: 'unparsable', reason: 'no file:line position' }
}

/** tsc `--pretty false` positions (merge-train-claim-typecheck `tscErrorFiles`, fail closed). */
function tscPositions(section: string): Positions {
  const tsc = tscErrorFiles(section)
  return tsc.kind === 'files' ? { kind: 'at', at: tsc.at } : tsc
}

/**
 * The findings of a gate that failed ONLY in typecheck and/or static-check phases: the last `FAILED_PHASES=` line's
 * FAIL phases (fail-fast ABORTED / KILLED collateral allowed; an INFRA fault is never a verdict). Deduplicated by
 * `file:line`, first phase wins. Pure.
 */
export function gateFindings(gateLog: string): GateFindings {
  const phases = parseFailedPhases(gateLog)
  const infra = phases.find(p => p.status === 'INFRA')
  if (infra) return { kind: 'other', reason: `infra fault in ${infra.label}` }
  const failed = phases.filter(p => p.status === 'FAIL').map(p => p.label)
  const isStatic = (l: string) => l === TYPECHECK_PHASE || l.startsWith(STATIC_PHASE_PREFIX)
  if (!failed.length || !failed.every(isStatic))
    return { kind: 'other', reason: `failed phases: ${failed.join(';') || 'none'}` }
  const findings = new Map<string, GateFinding>()
  for (const phase of failed) {
    const header = phase === TYPECHECK_PHASE ? phase : phase.slice(STATIC_PHASE_PREFIX.length)
    const section = gateSection(gateLog, header)
    if (section === null)
      return {
        kind: 'unparsable',
        phases: failed,
        reason: `gate log has no ${header} section`,
      }
    const pos = phase === TYPECHECK_PHASE ? tscPositions(section) : staticPositions(section)
    if (pos.kind === 'unparsable')
      return { kind: 'unparsable', phases: failed, reason: `${phase}: ${pos.reason}` }
    for (const p of pos.at) {
      const key = `${p.file}:${p.line}`
      if (!findings.has(key)) findings.set(key, { file: p.file, line: p.line, phase })
    }
  }
  return { kind: 'findings', phases: failed, findings: [...findings.values()] }
}

/**
 * The finding-owner ejection of a red batch gate, or why it keeps the split. Every finding needs line evidence naming
 * exactly one member (merge-batch-static-findings-blame `lineEvidence`); touching the file alone is never ownership.
 * An owner's `tests` are its findings' files; a file is `exclusive` to it only when no other owner holds a finding in
 * that file (red with it, green without it then proves the blame per finding, never per owner file set).
 */
function findingOwnership<B extends OwnedBranch>(
  git: GitRunner,
  repo: string,
  o: { readonly baseSha: string; readonly tip: string; readonly group: readonly B[] },
  findings: readonly GateFinding[],
): TestOwnership<B> | { readonly kind: 'all_own'; readonly reason: string } {
  let evidence: ReadonlyArray<LineEvidence<B>>
  try {
    evidence = lineEvidence(git, repo, o, findings)
  } catch (err) {
    return { kind: 'ambiguous', reason: (err as Error).message, reach: [] }
  }
  const byBranch = new Map<string, GateFinding[]>()
  const ownerOfFile = new Map<string, Set<string>>()
  for (const [i, f] of findings.entries()) {
    const e = evidence[i]!
    if (e.kind === 'ambiguous') return { kind: 'ambiguous', reason: e.reason, reach: [] }
    byBranch.set(e.owner.name, [...(byBranch.get(e.owner.name) ?? []), f])
    ownerOfFile.set(f.file, (ownerOfFile.get(f.file) ?? new Set()).add(e.owner.name))
  }
  const plan = planOpusEjection(o.group, findings, { byBranch, unattributed: [] })
  if (!plan.rest.length) return { kind: 'all_own', reason: 'every member owns a finding' }
  const carried = plan.ejected.find(e => e.branch.carry)
  if (carried)
    return {
      kind: 'ambiguous',
      reason: `findings owned by the carried ${carried.branch.name}`,
      reach: [],
    }
  const owners = plan.ejected.map(e => {
    const files = unique(byBranch.get(e.branch.name)!.map(f => f.file))
    return {
      member: e.branch,
      tests: files,
      exclusive: files.filter(f => ownerOfFile.get(f)!.size === 1),
    }
  })
  return { kind: 'eject', owners, tests: unique(findings.map(f => f.file)) }
}

/**
 * What a red gate's own log says about its culprits (merge-batch-static-attribution reads it first):
 *  - `eject`: line evidence names the owners (`line`: the STATIC_EJECT telemetry; `note`: a blamed owner's row);
 *  - `all_own`: line evidence blames every member, so nobody is healthy to re-gate apart (always so for a lone ticket);
 *  - `unnamed`: typecheck / static checks alone are red, but no line names one owner of every finding;
 *  - `not_static`: another phase failed, an infra fault, or no failed phase at all.
 */
export type LineOwnership<B> =
  | {
      readonly kind: 'eject'
      readonly own: EjectOwners<B>
      readonly phases: readonly string[]
      readonly line: string
      readonly note: (b: B, files: readonly string[]) => string
    }
  | {
      readonly kind: 'all_own' | 'unnamed'
      readonly phases: readonly string[]
      readonly reason: string
    }
  | { readonly kind: 'not_static'; readonly reason: string }

/** The line-level owners of a red (non-MAIN_RED) typecheck / static-only gate (scripts/merge-batch.mjs). */
export function lineOwnership<B extends OwnedBranch>(
  git: GitRunner,
  repo: string,
  o: {
    readonly baseSha: string
    readonly tip: string
    readonly group: readonly B[]
    readonly gateLog: string
  },
): LineOwnership<B> {
  const found = gateFindings(o.gateLog)
  switch (found.kind) {
    case 'other':
      return { kind: 'not_static', reason: found.reason }
    case 'unparsable':
      return { kind: 'unnamed', phases: found.phases, reason: found.reason }
    case 'findings': {
      const own = findingOwnership(git, repo, o, found.findings)
      if (own.kind === 'ambiguous')
        return { kind: 'unnamed', phases: found.phases, reason: own.reason }
      if (own.kind === 'all_own')
        return { kind: 'all_own', phases: found.phases, reason: own.reason }
      const names = own.owners.map(w => w.member.name).join(',')
      const at = found.findings.map(f => `${f.file}:${f.line}`).join(',')
      const phases = found.phases.join(';')
      const head = `STATIC_EJECT batch=${o.group.length}`
      const note = (b: B, files: readonly string[]) => {
        const sibs = o.group.filter(m => m !== b).map(m => `${m.name}@${short(m.sha)}`)
        const merged = `merged with ${short(o.baseSha)}${sibs.length ? ` + sibling(s) ${sibs.join(',')}` : ''}`
        return `ejected: ${phases} errors in ${files.join(',')} ${merged}; rest re-gated green`
      }
      return {
        kind: 'eject',
        own,
        phases: found.phases,
        line: `${head} branches=${names} phases=${phases} findings=${at}`,
        note,
      }
    }
    default:
      return assertNever(found)
  }
}
