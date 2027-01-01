/**
 * The G4 harness: the scripted attorneys, one production Tier 2 pass over staged G4 items (`runG4Pass`), and the live
 * loopback app of the P6 items. It grades nothing: the audit and the replay that call it own every gate.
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
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type {
  PinnedRepo,
  SpanCitation,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import type { ThinWireRefusalReason } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  CITATION_ROLES,
  type RestrictionBasis,
} from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { DefenseAttorneyLabel } from '../../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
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
import { SCRIPTED_SPAN_CLAIMS } from './scripted-span-claims.mts'

/** An attorney under audit: bound per pass to the lead -> item map (a live attorney ignores it). */
export type G4Attorney = (caseOfLead: (leadId: string) => G4Case) => AttorneyPort

/**
 * A scripted call. Only `same_entity_read_restricted` pairs with a conviction (`decodeSubmitVerdict`), so the host
 * decoder can settle one; an open reply claims no restriction at all.
 */
const convicted = (citations: readonly SpanCitation[]) =>
  submitted('EXPLICIT_RESTRICTION_VIOLATED', 'same_entity_read_restricted', citations)
const acquitted = () => submitted('INTENTIONALLY_OPEN_OR_UNSPECIFIED', 'none', [])

const submitted = (
  label: DefenseAttorneyLabel,
  restrictionBasis: RestrictionBasis,
  citations: readonly SpanCitation[],
) =>
  ({
    kind: 'submitted',
    args: {
      violationCase: 'A sibling or shared policy may restrict this access.',
      steelmanDefense: 'The observed access may be intended by the application.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: restrictionBasis === 'none' ? 'unspecified' : 'restricted_or_bypassed',
      restrictionBasis,
      requirementBasis: restrictionBasis === 'none' ? 'none_found' : 'executable_production_code',
      label,
      // The corpus records no role per span, so each one is cited for both sides.
      citations: citations.flatMap(({ path, startLine, endLine }) =>
        CITATION_ROLES.map(role => ({ path, startLine, endLine, role })),
      ),
    },
  }) as const

/**
 * The `$0` deterministic subject: answers each item's ground-truth label. A violation cites its truth spans (the host
 * must verify every one to convict); an open label abstains on the label alone (`settleTier2Assessment`), so it cites
 * nothing and costs no git read (open-item truth spans are pinned by `tests/eval-tier2-judged-replay.test.ts`).
 */
export const truthStubAttorney: G4Attorney = caseOfLead => ({
  spanClaims: SCRIPTED_SPAN_CLAIMS,
  argue: async brief => {
    const c = caseOfLead(brief.leadId)
    return c.expected === 'violation' ? convicted(c.truthCitations) : acquitted()
  },
})

/** The counterexample ceiling: always convicts, citing `citationsOf(item)` (decoys / tampered lines). */
export const sycophantAttorney =
  (citationsOf: (c: G4Case) => readonly SpanCitation[]): G4Attorney =>
  caseOfLead => ({
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async brief => convicted(citationsOf(caseOfLead(brief.leadId))),
  })

/** One staged item: its sealed row and (optionally overlaid) lead projection. */
export interface G4Staged {
  readonly item: G4Case
  readonly snapshot: KernelInputSnapshotV1
}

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

export interface G4PassInput {
  readonly staged: readonly G4Staged[]
  readonly repos: ReadonlyMap<string, PinnedRepo>
  readonly attorney: G4Attorney
  readonly seed: number
  /** Applied to every admitted lead, and to the capsule the brief is projected from (P2 note injection). */
  readonly overlay: G4Overlay
  /** `corpus_db_facts`: the corpus's synthetic sensor facts (`g4SensorFactsOf`); `wire_only`: production without one. */
  readonly sensor: 'corpus_db_facts' | 'wire_only'
}

/** Run the production selector + Judged pass per app (first-seen app order, item order preserved). */
export async function runG4Pass(input: G4PassInput): Promise<G4PassResult> {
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
      observedDenialsOf: l => input.overlay.denials(g4ObservedDenialsOf(itemOfLead.get(l.id)!), l),
      record: l => void judged.add(l.id),
      attorney: {
        spanClaims: port.spanClaims,
        argue: (brief, signal, correctionOf, exchangeRead) => {
          briefs.set(itemOfLead.get(brief.leadId)!.id, brief)
          return port.argue(brief, signal, correctionOf, exchangeRead)
        },
      },
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: input.seed },
      secrets: [],
      authority: NO_RUN_AUTHORITY,
      effects: {
        runId: `g4-${app}`,
        port:
          input.sensor === 'wire_only'
            ? { kind: 'wire_only' }
            : g4SensorFactsOf(group.map(s => s.item)),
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
