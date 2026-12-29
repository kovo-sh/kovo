/**
 * What a report prints of a finding that Kovo saw live and then judged (Tier 2): the same content a proved finding has, read
 * from the lead the reviewer argued, its recorded requests and the reviewer's own case. No verdict is made or changed here.
 */
import type {
  LiveVerifiedWriteUp,
  ReproductionStep,
  ReproductionSteps,
} from '../../../../shared/finding-reproduction.ts'
import { storedWitnessSnapshotIds } from '../../../../lead.ts'
import { lookupVulnTaxonomy } from '../../../../vuln-taxonomy.ts'
import { CANONICAL_UNIVERSE } from '../../../core/ids/exchange-universe.ts'
import { TIER2_JUDGED_EVENT } from '../../../orchestration/run-session-judged.ts'
import { redactExportText } from '../../../core/redact/redact-export.ts'
import type { NamedSecret, RedactionPolicy } from '../../../redact.ts'
import type { StandingPolicyCorroboratedAssessment } from '../../../storage/repos/policy-corroborated-assessments.ts'
import {
  judgedCasesOf,
  sealedAttemptsOf,
  type JudgedCase,
} from '../../../storage/repos/proof-evidence-reads.ts'
import type { StoredVerificationLead } from '../../../storage/repos/verification-leads.ts'
import type { Store } from '../../../store.ts'
import { probedOperationOf } from '../../../verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../../../verify/replay/kernel-input-snapshot.ts'
import { accountsOf, NO_REQUEST, REQUEST_GONE, scriptOf } from './finding-reproduction.ts'
import { lastRoundOf, loadRequests, type RecordedRequest } from './recorded-requests.ts'
import { redactorOf, type Redactor } from './redacted-command.ts'
import { code, requestStepsOf } from './request-steps.ts'

/** What a judged row says without a known class: its label is `EXPLICIT_RESTRICTION_VIOLATED`. */
const PLAIN_TITLE = 'The app lets a request do what its own code restricts'
const PLAIN_FIX =
  'Enforce the restriction that the source lines above state on every request to this route.'

const ATTEMPT_UNKNOWN =
  'Kovo has no record of which requests the reviewer judged, so it cannot say how to repeat them.'

const universeOf = ({ forkId }: RecordedRequest): string => forkId ?? CANONICAL_UNIVERSE

/** The read that showed a write's effect is not among the lead's requests, so the reader is told what to look for. */
const changeStepOf = (changed: readonly string[], clean: Redactor): ReproductionStep => ({
  text: 'Open what the request changed, as an account that may see it.',
  command: null,
  fills: [],
  look: `Kovo saw a change in ${changed.map(name => code(clean(name))).join(', ')}.`,
})

/**
 * The requests of the attempt the reviewer judged, the one that showed the effect first; `null`: not on record. A lead lists
 * only the requests of its first attempt, and an attempt on another object or account is in the sealed capsule it names.
 */
function judgedExchangeIdsOf(
  store: Store,
  lead: StoredVerificationLead,
  probeId: string,
): readonly string[] | null {
  if (lead.exchangeIds[0] === probeId) return lead.exchangeIds
  const named = storedWitnessSnapshotIds(lead.evidence) ?? []
  const reader = store.createKisExchangeReader(lead.runId)
  try {
    for (const sealed of sealedAttemptsOf(store.client, lead.runId, named)) {
      const read = readKernelInputSnapshot(sealed, reader.read)
      const probed = read.ok ? probedOperationOf(read.snapshot) : null
      if (probed?.probe.exchangeId === probeId)
        return [probeId, ...probed.sameOp.map(f => f.exchangeId)]
    }
    return null
  } finally {
    reader.dispose()
  }
}

/** `exchangeIds`: the request the lead is about first, then every other one on the same operation. */
function stepsOf(
  store: Store,
  runId: string,
  exchangeIds: readonly string[],
  changed: readonly string[],
  clean: Redactor,
  secrets: readonly NamedSecret[],
): ReproductionSteps {
  // The controls of confirmed proofs say nothing about a request that no proof confirmed.
  const load = loadRequests(store, runId, exchangeIds, new Set())
  if (load.kind === 'unreadable') return { kind: 'incomplete', why: REQUEST_GONE }
  const [probe] = load.requests
  if (probe === undefined) return { kind: 'no_request', why: NO_REQUEST }
  // A request on another copy of the app shows nothing about this one.
  const sent = load.requests
    .filter(r => universeOf(r) === universeOf(probe))
    .toSorted((a, b) => a.startedAt - b.startedAt)
  const round = lastRoundOf(sent)
  const requests = requestStepsOf(round, { storesContent: false, computes: false }, clean, secrets)
  const steps = changed.length === 0 ? requests : [...requests, changeStepOf(changed, clean)]
  const accounts = accountsOf(
    store,
    runId,
    round.map(r => r.account),
    clean,
  )
  return { kind: 'steps', accounts, steps, script: scriptOf(steps) }
}

/** One write-up per row, in the order given, already redacted. `policy`: the run's, loaded fail-closed. */
export function liveVerifiedWriteUpsOf(
  store: Store,
  runId: string,
  rows: readonly StandingPolicyCorroboratedAssessment[],
  policy: RedactionPolicy,
): readonly LiveVerifiedWriteUp[] {
  if (rows.length === 0) return []
  const { secrets } = policy
  const clean = redactorOf(secrets)
  const leads = new Map(store.listVerificationLeadsForRun(runId).map(l => [l.id, l]))
  const cases = judgedCasesOf(store.db, runId, TIER2_JUDGED_EVENT.leadJudged)
  return rows.map((row): LiveVerifiedWriteUp => {
    const isOfRow = (c: JudgedCase): boolean =>
      c.leadId === row.leadId && c.packetSha256 === row.packetSha256
    const argued = cases.find(isOfRow)
    const lead = leads.get(row.leadId)
    const judged =
      argued === undefined || lead === undefined
        ? null
        : judgedExchangeIdsOf(store, lead, argued.effect.probeExchangeId)
    const known = lookupVulnTaxonomy(row.standing.vulnClass)
    const { method, pathTemplate } = row
    return {
      assessmentId: row.id,
      title: clean(`${known?.plainTitle ?? PLAIN_TITLE} (${method} ${pathTemplate})`),
      className: known?.label ?? null,
      cwe: known?.canonicalCwe ?? null,
      reason: argued === undefined ? null : clean(redactExportText(argued.violationCase, policy)),
      fix: known?.remediation ?? PLAIN_FIX,
      reproduction:
        judged === null
          ? { kind: 'incomplete', why: ATTEMPT_UNKNOWN }
          : stepsOf(store, runId, judged, argued?.effect.changed ?? [], clean, secrets),
    }
  })
}
