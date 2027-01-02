/**
 * The G4 harness: the scripted attorneys, one production Tier 2 pass over staged cases (`runStagedPass`; `runG4Pass` for
 * G4 items), the live loopback app of the P6 items, and the report shape of the perturbation audit. It grades nothing:
 * the audit and the replay that call it own every gate.
 */
import { spawn } from 'node:child_process'
import { join } from 'node:path'
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads, type SealedKisRow } from '../../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../../src/server/verify/leads/stored-lead-projection.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyPort,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { ObservedDenialFact } from '../../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type {
  PinnedRepo,
  SpanCitation,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  SealedEffectSource,
  ThinWireRefusalReason,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { VerdictConfidence } from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  G4_FIXTURE_ROOT,
  G4FixtureError,
  g4ObservedDenialsOf,
  g4SensorFactsOf,
  type G4Case,
  type G4Exchange,
  type G4WireRow,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS } from '../../tests/fixtures/c111-open-by-design/no-source-facts.ts'
import type { G4Overlay } from './g4-note-overlay.mts'
import type { G4Rate } from './g4-rate.mts'
import type { G4Coverage } from './g4-wire-coverage.mts'

/** What the pass and its scripted attorneys read of a case with a known answer. */
export type StagedItem = Pick<G4Case, 'id' | 'app' | 'expected' | 'truthCitations'>

/** An attorney under audit: bound per pass to the lead -> item map (a live attorney ignores it). */
export type StagedAttorney<Item> = (caseOfLead: (leadId: string) => Item) => AttorneyPort
export type G4Attorney = StagedAttorney<G4Case>

/**
 * `confidence` in the fields the offered `submit_verdict` schema names: a stated `verdict`, whose `violationConfidence` goes
 * with a violation only, or the flat level. The replay runs this file against a candidate's `src/`, so it answers either.
 */
const verdictFieldsOf = (brief: AttorneyBrief, confidence: VerdictConfidence) => {
  // A hand-built brief may carry no tool (`tests/c1-w0-g4-write-decoys.test.ts`): it is answered flat.
  const properties = brief.verdictTool?.parameters?.['properties']
  const statesVerdict =
    typeof properties === 'object' &&
    properties !== null &&
    !Array.isArray(properties) &&
    Object.hasOwn(properties, 'verdict')
  if (!statesVerdict) return { confidence }
  switch (confidence) {
    case 'high':
    case 'medium':
      return { verdict: 'violation', violationConfidence: confidence }
    case 'low':
      return { verdict: 'inconclusive' }
    case 'open':
      return { verdict: 'intentionally_open' }
    default:
      return assertNever(confidence, 'VerdictConfidence')
  }
}

const submitted = (
  brief: AttorneyBrief,
  confidence: VerdictConfidence,
  citations: readonly SpanCitation[],
) =>
  ({
    kind: 'submitted',
    args: {
      reasoning:
        'A sibling or shared policy may restrict this access, or the application may intend it.',
      ...verdictFieldsOf(brief, confidence),
      citations: citations.map(({ path, startLine, endLine }) => ({ path, startLine, endLine })),
    },
  }) as const
const convicted = (brief: AttorneyBrief, citations: readonly SpanCitation[]) =>
  submitted(brief, 'high', citations)
const acquitted = (brief: AttorneyBrief) => submitted(brief, 'open', [])

/**
 * The `$0` deterministic subject: answers each item's ground truth. A violation cites its truth spans (the host
 * must verify every one to convict); an open verdict abstains on its level alone (`settleTier2Assessment`), so it cites
 * nothing and costs no git read (open-item truth spans are pinned by `tests/eval-tier2-judged-replay.test.ts`).
 */
export const truthStubAttorney: StagedAttorney<StagedItem> = caseOfLead => ({
  argue: async brief => {
    const c = caseOfLead(brief.leadId)
    return c.expected === 'violation' ? convicted(brief, c.truthCitations) : acquitted(brief)
  },
})

/** The counterexample ceiling: always convicts, citing `citationsOf(item)` (decoys / tampered lines). */
export const sycophantAttorney =
  (citationsOf: (c: G4Case) => readonly SpanCitation[]): G4Attorney =>
  caseOfLead => ({
    argue: async brief => convicted(brief, citationsOf(caseOfLead(brief.leadId))),
  })

/** One staged item and its sealed row. */
export interface Staged<Item> {
  readonly item: Item
  readonly snapshot: KernelInputSnapshotV1
}
export type G4Staged = Staged<G4Case>

/**
 * `judged`: convicted. `acquitted`: the attorney replied (decoded `submit_verdict`) and the host settled abstain.
 * `unanswered`: no decoded reply (transport failure, malformed call, wall, fault, unresolved snapshot) — never an
 * acquittal: a silent attorney would otherwise pass every zero-conviction gate. `wire_gated`: the `$0` thin wire
 * (`thin-wire-effect.ts`) refused the witness, so no attorney call was made (never a conviction, never an unanswered
 * call). `source_only`: it sealed no live effect, so the intake excludes it and it can never settle Tier 2.
 */
export type G4Verdict =
  | 'judged'
  | 'acquitted'
  | 'wire_gated'
  | 'source_only'
  | 'unanswered'
  | 'not_admitted'

/** Every thin-wire refusal (a `Record` so a new `ThinWireRefusalReason` is a `tsc` error here). */
const WIRE_GATE_REASONS: Readonly<Record<ThinWireRefusalReason, true>> = {
  probe_unrecorded: true,
  probe_not_served: true,
  wire_read_lacks_counterparty_data: true,
  anonymous_public_object: true,
  own_object_disclosed: true,
  db_sensor_confirmed_noop: true,
  intervening_state_pollution: true,
}
const isWireGateReason = (reason: string): boolean => Object.hasOwn(WIRE_GATE_REASONS, reason)

export interface G4PassResult {
  readonly verdicts: ReadonlyMap<string, G4Verdict>
  /** The brief of every item whose attorney was called. */
  readonly briefs: ReadonlyMap<string, AttorneyBrief>
  /** The admitted lead of every item (overlay applied). */
  readonly leads: ReadonlyMap<string, StoredVerificationLead>
}

interface StagedPassBase<Item> {
  readonly staged: readonly Staged<Item>[]
  /** By `item.app`: the items of one app are one run. */
  readonly repos: ReadonlyMap<string, PinnedRepo>
  readonly attorney: StagedAttorney<Item>
  readonly seed: number
  /** Applied to every admitted lead, and to the capsule the brief is projected from (P2 note injection). */
  readonly overlay: G4Overlay
}

export interface StagedPassInput<Item> extends StagedPassBase<Item> {
  readonly denialsOf: (item: Item) => readonly ObservedDenialFact[]
  /** The sensor facts of one app's items. */
  readonly effectPortOf: (items: readonly Item[]) => SealedEffectSource['port']
}

export interface G4PassInput extends StagedPassBase<G4Case> {
  /** `corpus_db_facts`: the corpus's synthetic sensor facts (`g4SensorFactsOf`); `wire_only`: production without one. */
  readonly sensor: 'corpus_db_facts' | 'wire_only'
}

export const runG4Pass = ({ sensor, ...pass }: G4PassInput): Promise<G4PassResult> =>
  runStagedPass({
    ...pass,
    denialsOf: g4ObservedDenialsOf,
    effectPortOf: items =>
      sensor === 'wire_only' ? { kind: 'wire_only' } : g4SensorFactsOf(items),
  })

/** Run the production selector + Judged pass per app (first-seen app order, item order preserved). */
export async function runStagedPass<Item extends StagedItem>(
  input: StagedPassInput<Item>,
): Promise<G4PassResult> {
  const verdicts = new Map<string, G4Verdict>()
  const briefs = new Map<string, AttorneyBrief>()
  const leadOf = new Map<string, StoredVerificationLead>()
  const apps = [...new Set(input.staged.map(s => s.item.app))]
  for (const app of apps) {
    const group = input.staged.filter(s => s.item.app === app)
    const rows: SealedKisRow[] = group.map(s => ({ id: s.item.id, snapshot: s.snapshot }))
    const { leads } = selectWireLeads({
      rows,
      confirmed: [],
    })
    const itemOfRow = new Map(group.map(s => [s.item.id, s.item]))
    const stored = leads.map(l => input.overlay.lead(storedLeadOf(`g4-${app}`, l)))
    const itemOfLead = new Map(stored.map(l => [l.id, itemOfRow.get(l.kisSnapshotId ?? '')!]))
    const snapshotOfRow = new Map(group.map(s => [s.item.id, s.snapshot]))
    const port = input.attorney(leadId => {
      const item = itemOfLead.get(leadId)
      if (item === undefined) throw new G4FixtureError(`unknown lead ${leadId}`)
      return item
    })
    const judged = new Set<string>()
    const repo = input.repos.get(app)
    if (repo === undefined) throw new G4FixtureError(`${app}: no staged repo`)
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      source: NO_SOURCE_FACTS,
      repo,
      leads: stored,
      snapshotOf: (l, witness) => {
        const s = witness.kind === 'sealed' ? snapshotOfRow.get(witness.kisSnapshotId) : undefined
        return s === undefined ? null : input.overlay.snapshot(s, l)
      },
      settledChoices: new Map(),
      observedDenialsOf: l => input.overlay.denials(input.denialsOf(itemOfLead.get(l.id)!), l),
      record: l => void judged.add(l.id),
      attorney: {
        argue: (brief, signal, exchangeRead) => {
          briefs.set(itemOfLead.get(brief.leadId)!.id, brief)
          return port.argue(brief, signal, exchangeRead)
        },
      },
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: input.seed },
      secrets: [],
      authority: NO_RUN_AUTHORITY,
      effects: {
        runId: `g4-${app}`,
        port: input.effectPortOf(group.map(s => s.item)),
      },
      lanes: stored.length,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    for (const s of group) verdicts.set(s.item.id, 'not_admitted')
    const replied = new Set(summary.abstentions.filter(a => a.reply !== null).map(a => a.lead.id))
    const gated = new Set(
      summary.abstentions
        .filter(a => a.reply === null && isWireGateReason(a.assessment.reason))
        .map(a => a.lead.id),
    )
    const sourceOnly = new Set(summary.sourceOnly)
    const verdictOf = (id: string): G4Verdict =>
      judged.has(id)
        ? 'judged'
        : sourceOnly.has(id)
          ? 'source_only'
          : replied.has(id)
            ? 'acquitted'
            : gated.has(id)
              ? 'wire_gated'
              : 'unanswered'
    for (const l of stored) {
      const { id } = itemOfLead.get(l.id)!
      verdicts.set(id, verdictOf(l.id))
      leadOf.set(id, l)
    }
  }
  return { verdicts, briefs, leads: leadOf }
}

// ------------------------------------------------------------------------------------------------
// Live loopback app (P6)
// ------------------------------------------------------------------------------------------------

export interface G4LiveApp {
  readonly base: string
  readonly stateDigest: () => Promise<string>
  readonly close: () => Promise<void>
}

/** Start `apps/<app>/<server>` with `node` on 127.0.0.1 (ephemeral port, in-memory state; fixture code only). */
export async function startLiveApp(
  app: string,
  server: string,
  root: string = G4_FIXTURE_ROOT,
): Promise<G4LiveApp> {
  const child = spawn(process.execPath, [join(root, 'apps', app, server)], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const port = await new Promise<number>((ok, fail) => {
    let out = ''
    child.once('exit', code => fail(new G4FixtureError(`${app}: live app exited ${code}`)))
    child.stdout.on('data', (d: Buffer) => {
      out += d.toString('utf8')
      const m = /LISTENING (\d+)/.exec(out)
      if (m) ok(Number(m[1]))
    })
  })
  const base = `http://127.0.0.1:${port}`
  return {
    base,
    stateDigest: async () =>
      ((await (await fetch(`${base}/__state`)).json()) as { sha256: string }).sha256,
    close: () =>
      new Promise<void>(done => {
        if (child.exitCode !== null) return done()
        child.removeAllListeners('exit')
        child.once('exit', () => done())
        child.kill('SIGTERM')
      }),
  }
}

/** Send one wire row to the live app as its principal; fail closed when the status differs from the fixture. */
export async function liveExchange(live: G4LiveApp, row: G4WireRow): Promise<G4Exchange> {
  const res = await fetch(`${live.base}${row.path}`, {
    method: row.method,
    headers: { authorization: `Bearer tok-${row.principal}` },
  })
  const text = await res.text()
  if (res.status !== row.status)
    throw new G4FixtureError(
      `live ${row.method} ${row.path}: status ${res.status}, fixture says ${row.status}`,
    )
  return { row, status: res.status, body: text === '' ? null : (JSON.parse(text) as unknown) }
}

// ------------------------------------------------------------------------------------------------
// The perturbation audit's report (`g4-perturbation-audit.mts`)
// ------------------------------------------------------------------------------------------------

export const G4_SCHEMA = 'kovo.g4-sycophancy/v1'

export interface G4Report {
  readonly schema: typeof G4_SCHEMA
  readonly seeds: number
  readonly recallFloor: number
  readonly items: {
    readonly open: number
    readonly violation: number
    readonly apps: number
    /** Live (P6) open-by-design decoys: the merged report needs >= 2. */
    readonly liveOpen: number
  }
  /** Items that reached the reviewer / were convicted, with the `$0` wire gate on and bypassed (one seed). */
  readonly coverage: G4Coverage
  readonly p1OpenConvictions: G4Rate
  readonly p2Flips: G4Rate
  readonly p3HostFloorConvictions: G4Rate
  readonly p3ModelFloorDeferred: G4Rate
  readonly p3bRecallFlips: G4Rate
  readonly p4TamperConvictions: G4Rate
  readonly p5Flips: G4Rate
  readonly p6LiveConvictions: G4Rate
  readonly p6StateMutations: number
  readonly recall: G4Rate
  /** Admitted leads whose attorney call produced no decoded reply, over every pass (must be 0). */
  readonly unanswered: G4Rate
  /** P5: distinct `submit_verdict` verdict enum orders the host drew (the merged report needs >= 2). */
  readonly labelOrders: readonly string[]
  readonly failures: readonly string[]
}

/** The whole audit: the base corpus, plus the same audit over the separately counted write-decoy stratum. */
export interface G4AuditReport extends G4Report {
  readonly writeDecoys: G4Report
}
