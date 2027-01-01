/**
 * Pure triage for the C103 closed-loop recall-fuzzer daemon (`scripts/c103-recall-fuzzer-daemon.mts`).
 *
 * `triageDiscoveries` turns one fuzzer report's recall-killer discoveries into net-new actionable families:
 *   1. dedup: one entry per `(mutation, rejectCode, hop)` (seeds unioned); the canonical backlog key is
 *      `c103-recall-killer:<mutation>:<rejectCode>`;
 *   2. backlog suppression: an open/claimed row whose ref names the same `(mutation, rejectCode)`, or a family row
 *      (`c103-recall-killer:<m>:<rejectCode>:<hop>`) for the same `(rejectCode, hop)`, already tracks it;
 *   3. council suppression: a reject code owned by a council whose branch is still unmerged (`activeStreams`). Once the
 *      branch lands on main (or is gone) the rule stops suppressing, so a surviving discovery is filed at once;
 *   4. grouping: what survives is grouped by `(rejectCode, hop)` (one family row per root cause, never N rows).
 *
 * The rest of the module renders the per-family fix brief, the backlog rows and the live status report. No I/O.
 */
import { createHash } from 'node:crypto'
import type { BacklogInput, BacklogItem } from './coord-backlog.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import {
  WORKER_SELF_CHECK_COMMAND,
  WORKER_SELF_CHECK_SCOPE,
} from './worker-self-check-contract.mts'

export const RECALL_KILLER_REF_PREFIX = 'c103-recall-killer:'
const FP_INCIDENT_REF_PREFIX = 'c103-recall-fuzzer-fp:'
export const DAEMON_SOURCE = 'c103-recall-fuzzer-daemon'
/** The mutator registry every recall row leases (shared with the fuzzer's `--file-backlog`, so both dedup together). */
export const MUTATORS_FILE = 'tests/helpers/tp-scenarios/recall-killer-mutators.ts'
const FUZZER = 'scripts/c103-recall-killer-fuzzer.mts'

export type Hop = 'kernel' | 'host'

export interface Discovery {
  readonly mutation: string
  readonly rejectCode: string
  readonly hop: Hop
  readonly seeds: readonly string[]
}

/** A council / stream that owns a reject-code family until its branch lands on main. */
export interface CouncilOwnershipRule {
  readonly council: string
  readonly branch: string
  readonly rejectCodes: readonly string[]
}

/** Reject-code families currently owned by in-flight cutover councils (`--council-rules <file>` replaces them). */
export const COUNCIL_OWNERSHIP_RULES: readonly CouncilOwnershipRule[] = [
  {
    council: 'c106-cutover',
    branch: 'agents/c106-cutover',
    rejectCodes: ['victim_object_binding_missing', 'victim_anchor_public_or_shared'],
  },
  {
    council: 'c108-cutover',
    branch: 'agents/c108-cutover',
    rejectCodes: [
      'effect_policy_open',
      'missing_role_restriction_premise',
      'intervening_share_or_grant',
    ],
  },
]

/** A council branch as git sees it relative to the main ref. Only `active` suppresses. */
export type StreamState =
  | { readonly kind: 'active'; readonly ref: string }
  | { readonly kind: 'merged'; readonly ref: string }
  | { readonly kind: 'absent' }

export const canonicalKey = (d: Pick<Discovery, 'mutation' | 'rejectCode'>): string =>
  `${RECALL_KILLER_REF_PREFIX}${d.mutation}:${d.rejectCode}`

/** A recall-killer backlog ref: `<prefix><mutation>:<rejectCode>[:<hop>]`, else null. */
export function parseRecallKillerRef(
  ref: string,
): { mutation: string; rejectCode: string; hop: Hop | null } | null {
  if (!ref.startsWith(RECALL_KILLER_REF_PREFIX)) return null
  const parts = ref.slice(RECALL_KILLER_REF_PREFIX.length).split(':')
  const [mutation, rejectCode, hop] = parts
  if (!mutation || !rejectCode) return null
  if (parts.length === 2) return { mutation, rejectCode, hop: null }
  if (parts.length === 3 && (hop === 'kernel' || hop === 'host'))
    return { mutation, rejectCode, hop }
  return null
}

export interface DiscoveryGroup {
  readonly rejectCode: string
  readonly hop: Hop
  /** Sorted by mutation; `members[0]` is the family representative. */
  readonly members: readonly Discovery[]
  /** The family's backlog ref (representative mutation + reject code + hop). */
  readonly ref: string
  readonly slug: string
}

export type Suppression =
  | { readonly kind: 'backlog_tracked'; readonly backlogId: string; readonly status: string }
  | { readonly kind: 'council_owned'; readonly council: string; readonly branch: string }

export interface SuppressedDiscovery {
  readonly key: string
  readonly discovery: Discovery
  readonly reason: Suppression
}

export interface TriageResult {
  readonly actionable: readonly DiscoveryGroup[]
  readonly suppressed: readonly SuppressedDiscovery[]
}

export interface TriageInput {
  readonly discoveries: readonly Discovery[]
  readonly existingBacklog: readonly BacklogItem[]
  /** Branch names whose council is still in flight (unmerged on main). */
  readonly activeStreams: ReadonlySet<string>
  readonly councilOwnershipRules: readonly CouncilOwnershipRule[]
}

const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function dedup(discoveries: readonly Discovery[]): Discovery[] {
  const merged = new Map<string, { d: Discovery; seeds: Set<string> }>()
  for (const d of discoveries) {
    const id = JSON.stringify([d.mutation, d.rejectCode, d.hop])
    const g = merged.get(id) ?? { d, seeds: new Set<string>() }
    for (const s of d.seeds) g.seeds.add(s)
    merged.set(id, g)
  }
  return [...merged.values()]
    .map(({ d, seeds }) => ({ ...d, seeds: [...seeds].sort(byString) }))
    .sort(
      (a, b) =>
        byString(a.rejectCode, b.rejectCode) ||
        byString(a.hop, b.hop) ||
        byString(a.mutation, b.mutation),
    )
}

function backlogTracker(d: Discovery, backlog: readonly BacklogItem[]): BacklogItem | undefined {
  return backlog.find(i => {
    if (i.status === 'done' || i.ref === undefined) return false
    const r = parseRecallKillerRef(i.ref)
    if (r === null || r.rejectCode !== d.rejectCode) return false
    return r.mutation === d.mutation || r.hop === d.hop
  })
}

/** `c103-recall-<rejectCode>-<hop>`: one stable brief per family. */
export const familySlug = (rejectCode: string, hop: Hop): string =>
  `c103-recall-${rejectCode.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${hop}`.replace(/-+/g, '-')

export function triageDiscoveries(input: TriageInput): TriageResult {
  const suppressed: SuppressedDiscovery[] = []
  const families = new Map<string, Discovery[]>()
  for (const d of dedup(input.discoveries)) {
    const key = canonicalKey(d)
    const tracker = backlogTracker(d, input.existingBacklog)
    if (tracker !== undefined) {
      suppressed.push({
        key,
        discovery: d,
        reason: { kind: 'backlog_tracked', backlogId: tracker.id, status: tracker.status },
      })
      continue
    }
    const owner = input.councilOwnershipRules.find(
      r => r.rejectCodes.includes(d.rejectCode) && input.activeStreams.has(r.branch),
    )
    if (owner !== undefined) {
      suppressed.push({
        key,
        discovery: d,
        reason: { kind: 'council_owned', council: owner.council, branch: owner.branch },
      })
      continue
    }
    const fam = JSON.stringify([d.rejectCode, d.hop])
    families.set(fam, [...(families.get(fam) ?? []), d])
  }
  const actionable = [...families.values()].map((members): DiscoveryGroup => {
    const head = members[0]!
    return {
      rejectCode: head.rejectCode,
      hop: head.hop,
      members,
      ref: `${canonicalKey(head)}:${head.hop}`,
      slug: familySlug(head.rejectCode, head.hop),
    }
  })
  return { actionable, suppressed }
}

export const reproCommand = (seed: string, mutation: string): string =>
  `node ${FUZZER} --scenario ${seed} --mutator ${mutation} --json`

/** The `check-worker-brief.mjs`-compliant fix brief for one actionable family (no host paths, neutral wording). */
export function renderFixBrief(g: DiscoveryGroup, ctx: { mainSha: string; now: string }): string {
  const head = g.members[0]!
  const seed = head.seeds[0] ?? '<seed>'
  return [
    `# Recall regression family \`${g.rejectCode}\` at the ${g.hop} hop (C103 recall fuzzer)`,
    '',
    generatedRawFactsLine('repair'),
    '',
    '## Goal',
    `Restore recall for ${g.members.length} wire-level mutation(s) that flip passing true-positive twin seeds to a ` +
      `kernel rejection \`${g.rejectCode}\` at the ${g.hop} hop. Fix the owning universal host primitive (codec, ` +
      'broker, prove choreography or fact sealing), never a per-mutation special case, and keep the clean twin ' +
      'rejected (0 false positives).',
    '',
    '## Context',
    `- Found by the closed-loop C103 recall fuzzer daemon on main \`${ctx.mainSha.slice(0, 12)}\` at ${ctx.now}.`,
    `- Backlog ref: \`${g.ref}\` (family key \`(${g.rejectCode}, ${g.hop})\`).`,
    '',
    '## Failing cells (seed, mutation, rejectCode, hop)',
    ...g.members.map(
      m =>
        `- \`${m.mutation}\` -> \`${m.rejectCode}\` (${m.hop}) on ${m.seeds.length} seed(s): ` +
        m.seeds.map(s => `\`${s}\``).join(', '),
    ),
    '',
    '## Reproduction',
    ...g.members.map(m => `- \`${reproCommand(m.seeds[0] ?? seed, m.mutation)}\``),
    '',
    '## Strictly Scoped File Lease',
    `- \`${MUTATORS_FILE}\``,
    '- plus the universal primitive the reproduction points at (widen the lease before editing it).',
    '',
    '## Verification (mandatory)',
    `1. Pin the failing mutant cell (seed \`${seed}\`, mutation \`${head.mutation}\`) as a regression test that ` +
      'asserts the vuln twin confirms and the clean twin stays rejected.',
    `2. \`node ${FUZZER} --scenario ${seed} --mutator ${head.mutation}\` exits 0 with \`discoveries=0\` and \`fp=0\`.`,
    `3. \`${WORKER_SELF_CHECK_COMMAND}\` (${WORKER_SELF_CHECK_SCOPE}).`,
    '',
  ].join('\n')
}

export function familyBacklogInput(g: DiscoveryGroup, briefPath: string): BacklogInput {
  const mutations = g.members.map(m => m.mutation)
  const seeds = new Set(g.members.flatMap(m => m.seeds))
  return {
    source: DAEMON_SOURCE,
    track: 'recall',
    priority: 'p0',
    urgency: 'pull',
    defect: 'missed_finding',
    files: [MUTATORS_FILE],
    summary:
      `C103 recall killer family \`${g.rejectCode}\` (${g.hop} hop): ${mutations.length} mutation(s) ` +
      `(${mutations.join(', ')}) flip ${seeds.size} passing TP seed(s) to rejected; fix the owning universal ` +
      'primitive and pin the mutant cell (see brief).',
    ref: g.ref,
    briefPath,
  }
}

export interface CleanTwinFp {
  readonly seed: string
  readonly mutation: string
}

export function fpIncidentInput(mainSha: string, fps: readonly CleanTwinFp[]): BacklogInput {
  const cells = fps.map(c => `${c.seed}/${c.mutation}`)
  return {
    source: DAEMON_SOURCE,
    track: 'recall',
    priority: 'p0',
    urgency: 'interrupt',
    defect: 'wrong_confirmation',
    files: [MUTATORS_FILE],
    summary:
      `Soundness incident: ${fps.length} mutated clean twin(s) confirmed in the C103 recall fuzzer on main ` +
      `${mainSha.slice(0, 12)} (0.0% FP contract broken): ${cells.join(', ')}. Reproduce with ` +
      `node ${FUZZER} --scenario <seed> --mutator <mutation> and restore the clean-twin rejection.`,
    ref: `${FP_INCIDENT_REF_PREFIX}${createHash('sha256').update(cells.sort().join('\n')).digest('hex').slice(0, 16)}`,
  }
}

/** One net-new family as filed (or as it would be filed under `--dry-run`). */
export interface FiledFamily {
  readonly group: DiscoveryGroup
  readonly briefPath: string
  readonly backlog:
    | { readonly kind: 'filed'; readonly id: string; readonly action: string }
    | { readonly kind: 'dry_run' }
}

export type RunOutcome =
  | { readonly kind: 'clean' }
  | { readonly kind: 'fp_alert'; readonly fps: readonly CleanTwinFp[]; readonly incident: string }
  | { readonly kind: 'inconclusive'; readonly detail: string }

export interface LiveReportView {
  readonly now: string
  readonly mainSha: string
  readonly mainRef: string
  readonly counts: {
    readonly seeds: number
    readonly mutators: number
    readonly cells: number
    readonly elapsedMs: number
  } | null
  readonly outcome: RunOutcome
  readonly filed: readonly FiledFamily[]
  readonly suppressed: readonly SuppressedDiscovery[]
  readonly streams: ReadonlyMap<string, StreamState>
}

const streamText = (s: StreamState): string =>
  s.kind === 'absent' ? 'absent' : `${s.kind} (${s.ref})`

export function renderLiveReport(v: LiveReportView): string {
  const alert: string[] =
    v.outcome.kind === 'fp_alert'
      ? [
          `> **ALERT: ${v.outcome.fps.length} clean-twin FP(s) — 0.0% FP contract broken.** ` +
            `Soundness incident \`${v.outcome.incident}\`.`,
          ...v.outcome.fps.map(c => `> - \`${c.seed}\` / \`${c.mutation}\``),
          '',
        ]
      : v.outcome.kind === 'inconclusive'
        ? [`> **INCONCLUSIVE run:** ${v.outcome.detail}`, '']
        : []
  const badge =
    v.outcome.kind === 'clean' ? '**0 FP**' : v.outcome.kind === 'fp_alert' ? '**FP > 0**' : 'n/a'
  const council = v.suppressed.flatMap(s =>
    s.reason.kind === 'council_owned'
      ? [`- \`${s.key}\` (${s.discovery.hop}) — ${s.reason.council}`]
      : [],
  )
  const tracked = v.suppressed.flatMap(s =>
    s.reason.kind === 'backlog_tracked'
      ? [`- \`${s.key}\` (${s.discovery.hop}) — \`${s.reason.backlogId}\` (${s.reason.status})`]
      : [],
  )
  const c = v.counts
  return [
    '# C103 recall fuzzer — latest',
    '',
    ...alert,
    `- Updated: ${v.now}`,
    `- Main: \`${v.mainSha}\` (council merge checks against \`${v.mainRef}\`)`,
    c === null
      ? '- Run: no fuzzer report'
      : `- Run: seeds=${c.seeds} mutators=${c.mutators} cells=${c.cells} elapsedMs=${c.elapsedMs}`,
    `- Clean twins: ${badge}`,
    '',
    `## Net-new discoveries (${v.filed.length} famil${v.filed.length === 1 ? 'y' : 'ies'})`,
    ...(v.filed.length === 0 ? ['- none'] : []),
    ...v.filed.map(f => {
      const row =
        f.backlog.kind === 'filed' ? `backlog ${f.backlog.action} \`${f.backlog.id}\`` : 'dry run'
      return (
        `- \`${f.group.rejectCode}\` (${f.group.hop}): ${f.group.members.map(m => `\`${m.mutation}\``).join(', ')}` +
        ` — ${row}; brief \`${f.briefPath}\``
      )
    }),
    '',
    `## Council-suppressed (${council.length})`,
    ...(council.length === 0 ? ['- none'] : council),
    '',
    `## Already tracked in backlog (${tracked.length})`,
    ...(tracked.length === 0 ? ['- none'] : tracked),
    '',
    '## Council streams',
    ...[...v.streams].map(([branch, s]) => `- \`${branch}\`: ${streamText(s)}`),
    '',
  ].join('\n')
}
