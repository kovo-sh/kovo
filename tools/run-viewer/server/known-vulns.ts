/**
 * What one run's records hold about each flaw its app is known to have. Everything here is read when the page is opened and
 * never before; no model is asked, and every sentence is one of `known-vulns-wording.ts`.
 *
 * Found or missed is what the run's own `report.json` says, never worked out here. A kernel record belongs to a flaw only
 * through the request it cites or its operation, never by its place or the number of records.
 */
import { existsSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import {
  withOperationSuffix,
  splitOperationSuffix,
} from '../../../src/server/protocol/operation-key.ts'
import { decodeProtocolRequest } from '../../../src/server/protocol/operation-ir.ts'
import { isUnauthenticatedPersonaId } from '../../../src/server/core/auth/unauthenticated-persona.ts'
import { kernelRoute } from '../../../src/server/core/url/route-shape.ts'
import { safeJsonParse } from '../../../src/server/core/ports/store-primitives.ts'
import {
  readSurfaceCheckpoint,
  type SurfaceCheckpointRead,
} from '../../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { LoopReader } from '../../../src/server/observability/loop-timeline-reader.ts'
import { senderOf as requestSenderOf } from '../../../src/server/core/ids/broker-assignment.ts'
import { ROOT_AGENT_ID } from '../../../src/server/observability/loop-timeline.ts'
import {
  allOf,
  lastOf,
  leadRows,
  type LeadReviewRow,
  readReviewBodies,
} from '../../../src/server/observability/post-loop-passes.ts'
import { RUN_TIMELINE_EVENT_KINDS } from '../../../src/server/observability/run-timeline-tracer.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import { readArtifactFileOnDisk } from '../../../src/server/storage/store-session-files.ts'
import { readRejectCode } from '../../../src/server/verify/leads/reject-lattice.ts'
import { readRegularFile } from '../collect/run-copy.ts'
import type {
  KnownVuln,
  KnownVulnExchange,
  KnownVulnFact,
  KnownVulnFacts,
  KnownVulnRequest,
  KnownVulns,
  ReasonText,
  ReviewResultKind,
  SavedBody,
} from '../shared.ts'
import { type AnswerKey, isSolutionConfirmed, type KnownCase, pickKey } from './known-vulns-keys.ts'
import { CaseMatcher, type DeclaredRoute, endpointsOf } from './known-vulns-match.ts'
import {
  codeLabel,
  rejectReason,
  say,
  sayCode,
  sayCount,
  sayRequests,
  skipReason,
} from '../ui/known-vulns-wording.ts'
import { columnsOf } from './run-index.ts'
import type { RunRecords } from './run-records.ts'

const PROOF_EVENT = 'v9.option7.verify_result'
const ALLOWED_EVENT = 'broker.allowed'
const LOST_KERNEL_EVENT = 'v11.kis.persist_failed'
const JUDGED_EVENT = 'policy.tier2_judged.lead_judged'
const ABSTAINED_EVENT = 'policy.tier2_judged.lead_abstained'
/** The reviewer's label for a lead it cleared. */
const CLEARED = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'

const textOrNull = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? value : null
const NO_CASES: ReadonlySet<string> = new Set()

const reasonOf = (code: string): ReasonText => {
  const reading = readRejectCode(code)
  return rejectReason(code, reading.kind === 'registered' ? reading.cls : undefined)
}

/** The columns of `wanted` the table has, or null when it lacks one of `needed`: an older Kovo made the run. */
function columnsFor(
  db: DatabaseSync,
  table: string,
  needed: readonly string[],
  wanted: readonly string[] = [],
): string | null {
  const present = columnsOf(db, table)
  if (!needed.every(column => present.has(column))) return null
  return [...needed, ...wanted.filter(column => present.has(column))].join(', ')
}

// --- The run's own score ---------------------------------------------------------------------------------------------

const ids = z.array(z.string())
const reportSchema = z.object({
  schema: z.literal('kovo-bench-report/v1'),
  orgBench: z.object({
    /** The version of the answer key the run was scored with. */
    solutionsSha: z.string().nullish(),
    apps: z.array(
      z.object({
        app: z.string(),
        runId: z.string().optional(),
        /** Confirmed findings only; `tiers.combined` adds what the review upheld. */
        hitExpectedIds: ids,
        missedExpectedIds: ids,
        tiers: z.object({ combined: z.object({ hitExpectedIds: ids }) }).optional(),
        /** Flaws of low severity, which are in none of the lists above. */
        belowFloorLow: z.object({ expectedIds: ids.optional() }).optional(),
      }),
    ),
  }),
})

interface Score {
  readonly keyCommit: string | null
  readonly found: ReadonlySet<string>
  readonly foundByReview: ReadonlySet<string>
  readonly missed: ReadonlySet<string>
  /** Left out of the score for their low severity. */
  readonly notCounted: ReadonlySet<string>
  readonly problem: string | null
}

/** The report beside the run's database, or beside the `data/` folder that holds it. */
function readScore({ dataDir, runId }: RunRecords): Score {
  const none = {
    ...{ keyCommit: null, found: NO_CASES, foundByReview: NO_CASES, missed: NO_CASES },
    notCounted: NO_CASES,
  }
  const dirs = basename(dataDir) === 'data' ? [dataDir, dirname(dataDir)] : [dataDir]
  const path = dirs.map(dir => join(dir, 'report.json')).find(file => existsSync(file))
  if (path === undefined) return { ...none, problem: null }
  let report: z.output<typeof reportSchema>
  try {
    report = reportSchema.parse(JSON.parse(readRegularFile(path).toString('utf8')))
  } catch (error) {
    console.error(`run viewer: the report of run ${runId} cannot be read:`, error)
    return { ...none, problem: say('reportUnreadable') }
  }
  const { apps, solutionsSha } = report.orgBench
  // A report that names no run can only be about the folder's one run.
  const own =
    apps.find(app => app.runId === runId) ??
    (apps.length === 1 && apps[0]!.runId === undefined ? apps[0] : undefined)
  if (own === undefined) return { ...none, problem: say('reportOtherRun') }
  return {
    keyCommit: solutionsSha ?? null,
    found: new Set(own.hitExpectedIds),
    foundByReview: new Set(own.tiers?.combined.hitExpectedIds),
    missed: new Set(own.missedExpectedIds),
    notCounted: new Set(own.belowFloorLow?.expectedIds),
    problem: null,
  }
}

/** The report may name a flaw by its solution's ID (`scoreId`), not by the key's own. */
function scoreOf(score: Score, known: KnownCase): KnownVuln['score'] {
  const id = known.scoreId ?? known.caseId
  const { found, foundByReview, missed, notCounted } = score
  if (notCounted.has(id)) return { kind: 'not_counted', text: say('notCounted') }
  if (found.has(id)) return { kind: 'found', text: say('found') }
  if (foundByReview.has(id)) return { kind: 'found', text: say('foundByReview') }
  if (missed.has(id)) return { kind: 'missed', text: say('missed') }
  return { kind: 'not_scored', text: say('notScored') }
}

// --- What the run recorded -------------------------------------------------------------------------------------------

/** Routes read from a spec or the source. One that was only seen in a request may be a concrete path, so it is no route. */
const DECLARED: ReadonlySet<string> = new Set(['declared_spec', 'served_spec', 'source_attested'])

function declaredRoutes(db: DatabaseSync, runId: string): DeclaredRoute[] {
  // The page says less without these routes, but everything else it shows is still on record.
  const unread = (cause: unknown): DeclaredRoute[] => {
    console.error(`run viewer: the declared routes of run ${runId} cannot be read:`, cause)
    return []
  }
  let read: SurfaceCheckpointRead
  try {
    read = readSurfaceCheckpoint({ db, runId })
  } catch (error) {
    return unread(error)
  }
  if (read.kind === 'invalid') return unread(read.reason)
  if (read.kind === 'absent') return []
  return read.surface.operations
    .filter(({ sources }) => sources.some(source => DECLARED.has(source)))
    .map(({ identity: { operation } }) => operation)
}

/** Whose login a request carried. */
type Sender =
  | { readonly kind: 'user'; readonly name: string }
  | { readonly kind: 'no_login' }
  | { readonly kind: 'not_recorded' }

/** What the broker records of a request that carried no login of any kind, in place of the login's fingerprint. */
const NO_LOGIN_SENT = 'anon'

/** A missing name alone says little: the request may have carried a login Kovo had no name for. */
function senderOf(name: string | null, fingerprint: string | null): Sender {
  if (name === null)
    return fingerprint === NO_LOGIN_SENT ? { kind: 'no_login' } : { kind: 'not_recorded' }
  return isUnauthenticatedPersonaId(name) ? { kind: 'no_login' } : { kind: 'user', name }
}

function senderText(sender: Sender): string {
  switch (sender.kind) {
    case 'user':
      return sender.name
    case 'no_login':
      return say('noLogin')
    case 'not_recorded':
      return say('userNotRecorded')
  }
}

const isSuccess = (status: number): boolean => status >= 200 && status < 300

const summaryOf = (requests: readonly Exchange[]): string => {
  const senders = requests.map(({ sender }) => sender)
  return sayRequests({
    requests: requests.length,
    users: new Set(senders.flatMap(own => (own.kind === 'user' ? [own.name] : []))).size,
    hasNoLogin: senders.some(({ kind }) => kind === 'no_login'),
    hasUnknownUser: senders.some(({ kind }) => kind === 'not_recorded'),
    successful: requests.filter(({ status }) => isSuccess(status)).length,
  })
}

interface Exchange {
  readonly id: string
  readonly method: string
  readonly target: string
  readonly sender: Sender
  readonly status: number
  readonly at: number
  readonly worker: string | null
  readonly session: string | null
}

interface Kernel {
  readonly check: string
  readonly outcome: string
  readonly reasonCode: string | null
  /** The request the kernel judged. */
  readonly probe: string | null
  /** Every other request its claims cite. */
  readonly evidence: ReadonlySet<string>
  readonly operation: string | null
}

/** Every text in `value`: the claims of a kernel record cite requests by ID, alone and in lists. */
function* textsIn(value: unknown): Generator<string> {
  if (typeof value === 'string') yield value
  else if (value !== null && typeof value === 'object')
    for (const item of Object.values(value)) yield* textsIn(item)
}

/** The path as it was sent, without its query, which may hold anything. */
const routeText = (method: string, target: string): string =>
  `${method} ${target.split(/[?#]/, 1)[0]}`
/** The same with every ID and token folded. */
const foldedRoute = (method: string, target: string): string =>
  routeText(method, kernelRoute(target))

class RunFacts {
  readonly matcher: CaseMatcher
  readonly db: DatabaseSync
  private readonly run: RunRecords
  private readonly store: ReturnType<RunRecords['asStore']>

  constructor(run: RunRecords, cases: readonly KnownCase[]) {
    this.run = run
    this.store = run.asStore()
    this.db = this.store.client
    this.matcher = new CaseMatcher(cases, declaredRoutes(this.db, run.runId))
  }

  events(kinds: readonly string[]) {
    return this.store.eventsOfKinds(this.run.runId, kinds)
  }

  details(kind: string): Readonly<Record<string, unknown>>[] {
    return this.events([kind]).map(({ detail }) => (detail ?? {}) as Record<string, unknown>)
  }

  count(kind: string): number {
    const sql = 'SELECT count(*) AS n FROM events WHERE run_id = ? AND kind = ?'
    return Number(this.db.prepare(sql).get(this.run.runId, kind)?.n)
  }

  /** Oldest first. Null: this run's Kovo saved no requests. `only`: just this one. */
  exchanges(only: string | null = null): Exchange[] | null {
    const needed = ['id', 'run_id', 'method', 'path_and_query', 'status', 'created_at']
    const more = ['persona_handle', 'credential_fingerprint', 'worker_id', 'assignment_id']
    const columns = columnsFor(this.db, 'broker_exchanges', needed, more)
    if (columns === null) return null
    const sql = `SELECT ${columns} FROM broker_exchanges WHERE run_id = ? AND id = coalesce(?, id)
      ORDER BY created_at, rowid`
    return this.db
      .prepare(sql)
      .all(this.run.runId, only)
      .map(row => ({
        id: String(row.id),
        method: String(row.method).toUpperCase(),
        target: String(row.path_and_query),
        sender: senderOf(textOrNull(row.persona_handle), textOrNull(row.credential_fingerprint)),
        status: Number(row.status),
        at: Number(row.created_at),
        worker: textOrNull(row.worker_id),
        session: textOrNull(row.assignment_id),
      }))
  }

  casesOf({ id, method, target }: Exchange): ReadonlySet<string> {
    return this.matcher.match(method, target, () => this.operationOf(id))
  }

  /** The operation a single-address API was asked for, read from the saved request; empty for a plain route. */
  private operationOf(exchangeId: string): string {
    const columns = columnsFor(
      ...([this.db, 'broker_exchanges', ['method', 'path_and_query', 'req_headers']] as const),
      ['req_body_artifact_id'],
    )
    if (columns === null) return ''
    const row = this.db
      .prepare(`SELECT ${columns} FROM broker_exchanges WHERE id = ?`)
      .get(exchangeId)
    const path = String(row?.path_and_query)
    const saved = textOrNull(row?.req_body_artifact_id)
    const body = saved === null ? null : this.artifact(saved)
    const { opId } = decodeProtocolRequest({
      ...{ method: String(row?.method), path },
      headers: safeJsonParse<Record<string, string>>(String(row?.req_headers), {}),
      ...(body !== null && { body }),
    })
    // An operation its path already names, as in `/trpc/loan.get`, is a route like any other.
    return splitOperationSuffix(withOperationSuffix(path.split(/[?#]/, 1)[0]!, opId)).opId
  }

  artifact(id: string): string | null {
    return readArtifactFileOnDisk(this.run.dataDir, this.run.runId, id, 'blobs')
  }

  kernels(): Kernel[] {
    const needed = ['run_id', 'oracle', 'op_id', 'outcome', 'reason_code', 'attempt_index']
    const columns = columnsFor(this.db, 'kernel_input_snapshots', [...needed, 'snapshot_json'])
    if (columns === null) return []
    // Only the claims: the rest of a record may be large, and its digests no longer fit once a copy is cleaned.
    const sql = `SELECT ${needed.join(', ')}, CASE WHEN json_valid(snapshot_json)
      THEN json_extract(snapshot_json, '$.claims') END AS claims
      FROM kernel_input_snapshots WHERE run_id = ? ORDER BY attempt_index`
    return this.db
      .prepare(sql)
      .all(this.run.runId)
      .map(row => {
        const claims = safeJsonParse<Record<string, unknown> | null>(String(row.claims), null)
        const probe = textOrNull(claims?.probe)
        const evidence = new Set(textsIn(claims))
        if (probe !== null) evidence.delete(probe)
        return {
          ...{ check: String(row.oracle), outcome: String(row.outcome), probe, evidence },
          ...{ reasonCode: textOrNull(row.reason_code), operation: textOrNull(row.op_id) },
        }
      })
  }

  storedLeads() {
    const needed = ['id', 'run_id', 'operation_key', 'vuln_class', 'reject_code', 'created_at']
    const columns = columnsFor(this.db, 'verification_leads', needed)
    if (columns === null) return []
    const sql = `SELECT ${columns} FROM verification_leads WHERE run_id = ? ORDER BY created_at, rowid`
    return this.db
      .prepare(sql)
      .all(this.run.runId)
      .map(row => ({
        ...{ id: String(row.id), operation: String(row.operation_key) },
        ...{ vulnClass: String(row.vuln_class), rejectCode: textOrNull(row.reject_code) },
      }))
  }

  /** Who sent a request: the loop's own record of it, else the name the sender had on the wire. */
  senders(): (exchange: Exchange) => KnownVulnRequest['agent'] {
    const loop = new LoopReader(
      this.events(RUN_TIMELINE_EVENT_KINDS),
      this.run.status === 'running',
    )
    const senders = loop.senders()
    const names = new Map(loop.phase().agents.map(({ id, name }) => [id, name]))
    return ({ id, worker, session }) => {
      const known = senders.get(id)
      if (known) return known
      const sender = requestSenderOf({ workerId: worker, assignmentId: session })
      switch (sender.kind) {
        case 'run_session':
          return { id: ROOT_AGENT_ID, name: say('runSession') }
        case 'agent':
          return { id: sender.agentId, name: names.get(sender.agentId) ?? sender.agentId }
        case 'not_recorded':
          return { id: null, name: say('agentNotRecorded') }
        default:
          return assertNever(sender, 'Sender')
      }
    }
  }
}

// --- What became of the leads ----------------------------------------------------------------------------------------

/** The step a fact proves was reached, by its place in the run. */
const STEPS = ['Request', 'Proof', 'Kernel', 'Lead', 'Review'] as const
type Step = (typeof STEPS)[number]

interface LeadFact {
  readonly cases: ReadonlySet<string>
  readonly fact: KnownVulnFact
  /** What the review did with it. */
  readonly review: KnownVulnFact
  readonly step: Step
}

const FACT = { reason: null, note: null, requestId: null, reviewId: null } as const

/** Whether a reviewer looked at the lead. */
function wasReviewed(kind: ReviewResultKind): boolean {
  return !['skipped', 'merged', 'not_reached'].includes(kind)
}

/** What the passes of before the timeline's records said of a lead: upheld, cleared or neither. */
function judgedLeads(facts: RunFacts): ReadonlyMap<string, ReviewResultKind> {
  const upheld = facts
    .details(JUDGED_EVENT)
    .map(({ leadId }) => [String(leadId), 'flaw_seen_live'] as const)
  const others = facts
    .details(ABSTAINED_EVENT)
    .map(
      ({ leadId, label }) =>
        [String(leadId), label === CLEARED ? 'no_violation' : 'not_enough_evidence'] as const,
    )
  return new Map<string, ReviewResultKind>([...others, ...upheld])
}

function reasonOfResult(result: LeadReviewRow['result']): ReasonText | null {
  if (!('reason' in result)) return null
  return result.kind === 'skipped' ? skipReason(result.reason) : reasonOf(result.reason)
}

/** `rejectCode`: why its proof was rejected. */
const leadFact = (
  { vulnClass }: { readonly vulnClass: string },
  rejectCode: string | null,
): KnownVulnFact => ({
  ...FACT,
  text: say('leadOf', { vulnClass: sayCode(vulnClass) }),
  reason: rejectCode === null ? null : reasonOf(rejectCode),
})

/** Every lead of the plan, and every stored one no plan names. `planRecorded`: false for a run from before plans were kept. */
function readLeads(facts: RunFacts, isRunning: boolean) {
  const { matcher } = facts
  const stored = new Map(facts.storedLeads().map(lead => [lead.id, lead]))
  const { attempts } = readReviewBodies(facts.events(RUN_TIMELINE_EVENT_KINDS))
  const latest = [...attempts].at(-1)?.[0]
  const planned = [...attempts].flatMap(([attemptId, bodies]) => {
    const rows = leadRows(attemptId, bodies, isRunning && attemptId === latest)
    const byId = new Map(rows.map(row => [row.leadId, row]))
    const again = new Set(allOf(bodies, 'review_reopened').map(({ reopens }) => reopens))
    return rows.map((row): LeadFact => {
      const { leadId, operation, vulnClass, result, packetSha256 } = row
      const lead = stored.get(leadId)
      stored.delete(leadId)
      const reviewId =
        row.reviewId ?? (result.kind === 'merged' ? byId.get(result.into)?.reviewId : null)
      const key = lead?.operation ?? operation
      const name = { vulnClass: lead?.vulnClass ?? vulnClass ?? '' }
      return {
        cases: key === null ? NO_CASES : matcher.matchKey(key),
        step: wasReviewed(result.kind) ? 'Review' : 'Lead',
        fact: leadFact(name, lead?.rejectCode ?? null),
        review: {
          ...FACT,
          text: say('reviewOf', {
            vulnClass: sayCode(name.vulnClass),
            outcome: say(result.kind),
          }),
          reason: reasonOfResult(result),
          note: packetSha256 !== null && again.has(packetSha256) ? say('reviewedTwice') : null,
          reviewId: reviewId ?? null,
        },
      }
    })
  })
  const judged = judgedLeads(facts)
  const unplanned = [...stored.values()].map((lead): LeadFact => {
    const result = judged.get(lead.id)
    return {
      cases: matcher.matchKey(lead.operation),
      step: result === undefined ? 'Lead' : 'Review',
      fact: leadFact(lead, lead.rejectCode),
      review: {
        ...FACT,
        text: say('reviewOf', {
          vulnClass: sayCode(lead.vulnClass),
          outcome: say(result ?? 'leadNotPlanned'),
        }),
      },
    }
  })
  const bodies = [...attempts.values()].flat()
  const skipped = lastOf(bodies, 'review_skipped')
  const planRecorded = lastOf(bodies, 'leads_planned') !== undefined
  /** Said of every flaw, with or without a lead. */
  const pass: KnownVulnFact[] =
    skipped !== undefined && !planRecorded
      ? [{ ...FACT, text: say('reviewPassSkipped'), reason: skipReason(skipped.reason) }]
      : planRecorded
        ? []
        : [{ ...FACT, text: say('planNotRecorded') }]
  return { leads: [...planned, ...unplanned], pass }
}

// --- The page --------------------------------------------------------------------------------------------------------

export function knownVulnsOf(
  run: RunRecords,
  versions: readonly AnswerKey[],
  startedAt: number | null,
): KnownVulns {
  const score = readScore(run)
  const { key, keyNewerThanRun } = pickKey(versions, { keyCommit: score.keyCommit, startedAt })
  const facts = new RunFacts(run, key.cases)
  const { matcher } = facts

  const saved = facts.exchanges()
  const exchanges = saved ?? []
  const casesByExchange = new Map(exchanges.map(own => [own.id, facts.casesOf(own)]))
  const casesByRequest = (id: string | null) => (id === null ? undefined : casesByExchange.get(id))

  let unrouted = 0
  const proofs = facts.details(PROOF_EVENT).map(detail => {
    const requestId = textOrNull(detail.targetExchangeId)
    const [method, path] = [textOrNull(detail.targetMethod), textOrNull(detail.targetPath)]
    const byRequest = casesByRequest(requestId)
    if (byRequest === undefined && (method === null || path === null)) unrouted += 1
    const cases =
      byRequest ??
      (method === null || path === null
        ? NO_CASES
        : matcher.match(method.toUpperCase(), path, () => ''))
    const code = textOrNull(detail.rejectedBy) ?? textOrNull(detail.reason)
    const check = sayCode(String(detail.oracleId ?? ''))
    const fact: KnownVulnFact = {
      ...{ ...FACT, requestId: byRequest === undefined ? null : requestId },
      text: say(detail.verified === true ? 'proofConfirmed' : 'proofRejected', { check }),
      reason: detail.verified === true || code === null ? null : reasonOf(code),
    }
    return { cases, fact, isRejected: detail.verified !== true }
  })

  const kernels = facts
    .kernels()
    .map(({ probe, operation, check, outcome, reasonCode, evidence }) => {
      const byRequest = casesByRequest(probe)
      const cases = byRequest ?? (operation === null ? NO_CASES : matcher.matchKey(operation))
      const fact: KnownVulnFact = {
        ...{ ...FACT, requestId: byRequest === undefined ? null : probe },
        text: say('kernelOutcome', { outcome, check }),
        reason: reasonCode === null ? null : reasonOf(reasonCode),
      }
      return { cases, fact, probe, evidence, outcome }
    })
  const badges = new Map<string, Set<string>>()
  const badge = (id: string, text: string) =>
    badges.set(id, (badges.get(id) ?? new Set()).add(text))
  for (const { probe, evidence, outcome } of kernels) {
    if (probe !== null) badge(probe, say('kernelChecked', { outcome }))
    for (const id of evidence) if (casesByExchange.has(id)) badge(id, say('kernelEvidence'))
  }

  /** No login was taken out of a withheld run, and a path may hold one. */
  const shownRoute = run.text.kind === 'withheld' ? foldedRoute : routeText
  const { leads, pass } = readLeads(facts, run.status === 'running')
  const agentOf = facts.senders()
  /** As many requests saved as let out, so one that is not there was not sent. */
  const isComplete = exchanges.length > 0 && facts.count(ALLOWED_EVENT) === exchanges.length
  const seen = new Map<string, { method: string; target: string; ids: string[] }>()
  for (const { id, method, target } of exchanges) {
    const route = foldedRoute(method, target)
    const own = seen.get(route) ?? { method, target, ids: [] }
    own.ids.push(id)
    seen.set(route, own)
  }

  const titles = new Map(key.cases.map(({ caseId, title }) => [caseId, title]))
  const cases = key.cases.map((known): KnownVuln => {
    const { caseId } = known
    const has = ({ cases: own }: { readonly cases: ReadonlySet<string> }) => own.has(caseId)
    const factsOf = (
      own: readonly { readonly fact: KnownVulnFact }[],
      some: string,
      none: 'noProofRecord' | 'noKernelRecord' | 'noLeadRecord',
    ): KnownVulnFacts => ({
      text: own.length > 0 ? some : say(none),
      items: own.map(({ fact }) => fact),
    })
    const requests = exchanges.filter(({ id }) => casesByExchange.get(id)!.has(caseId))
    const [ownProofs, ownKernels, ownLeads] = [
      proofs.filter(has),
      kernels.filter(has),
      leads.filter(has),
    ]
    const nothingSent = say(
      isComplete && !matcher.isInDoubt(caseId) ? 'noRequestSent' : 'noRequestRecord',
    )
    const reached = new Set<Step>([
      ...(requests.length > 0 ? (['Request'] as const) : []),
      ...(ownProofs.length > 0 ? (['Proof'] as const) : []),
      ...(ownKernels.length > 0 ? (['Kernel'] as const) : []),
      ...ownLeads.map(({ step }) => step),
    ])
    const furthest = STEPS.findLast(step => reached.has(step))
    const groups = Map.groupBy(requests, ({ sender, method, target, status }) =>
      JSON.stringify([sender, shownRoute(method, target), status]),
    )
    const isUnmatchable = matcher.isUnmatchable(caseId)
    const shared = matcher.sharingWith(caseId).map(id => titles.get(id)!)
    const reviews = [...ownLeads.map(({ review }) => review), ...pass]
    const rejected = ownProofs.filter(({ isRejected }) => isRejected).length
    const counts = [
      requests.length > 0 ? sayCount('Request', requests.length) : nothingSent,
      ...(ownProofs.length > 0 ? [sayCount('Proof', ownProofs.length)] : []),
      ...(rejected > 0 ? [sayCount('Rejected', rejected)] : []),
    ]
    return {
      ...{ id: caseId, title: known.title, description: known.description },
      ...{ severity: known.severity, vulnClass: codeLabel(known.vulnClass) },
      expectedCheck: known.expectedCheck ? codeLabel(known.expectedCheck) : null,
      parameter: isSolutionConfirmed(known) ? textOrNull(known.parameter) : null,
      routes: endpointsOf(known).map(({ method, pathTemplate }) => `${method} ${pathTemplate}`),
      score: scoreOf(score, known),
      headline: isUnmatchable
        ? say('matchingUnavailable')
        : furthest === undefined
          ? nothingSent
          : say(`furthest${furthest}`),
      counts: isUnmatchable || furthest === undefined ? null : counts.join(' · '),
      notices: [
        ...(shared.length > 0 ? [say('sharedRoute', { others: shared.join(', ') })] : []),
        ...(matcher.hasUnnamed(caseId) && !isUnmatchable ? [say('matchingUnavailable')] : []),
      ],
      records: isUnmatchable
        ? null
        : {
            requests: requests.length > 0 ? summaryOf(requests) : nothingSent,
            groups: [...groups.values()].map(own => ({
              persona: senderText(own[0]!.sender),
              route: shownRoute(own[0]!.method, own[0]!.target),
              status: own[0]!.status,
              requests: own.map(exchange => ({
                ...{ id: exchange.id, at: exchange.at, agent: agentOf(exchange) },
                kernel: [...(badges.get(exchange.id) ?? [])],
              })),
            })),
            proofs: factsOf(
              ownProofs,
              say('proofCount', { count: ownProofs.length }),
              'noProofRecord',
            ),
            kernel: factsOf(ownKernels, sayCount('Kernel', ownKernels.length), 'noKernelRecord'),
            leads: factsOf(ownLeads, say('leadCount', { count: ownLeads.length }), 'noLeadRecord'),
            review: {
              text: say('review'),
              items: reviews.length > 0 ? reviews : [{ ...FACT, text: say('leadNotPlanned') }],
            },
          },
      similarRoutes: isUnmatchable
        ? []
        : [...seen].flatMap(([route, { target, ids: own }]) => {
            const others = own.filter(id => !casesByExchange.get(id)!.has(caseId))
            if (others.length === 0 || !matcher.isNearTo(caseId, target)) return []
            return [say('similarRoute', { route, count: others.length })]
          }),
    }
  })

  const scored = (kind: KnownVuln['score']['kind']) =>
    cases.filter(({ score: own }) => own.kind === kind).length
  const lost = facts.count(LOST_KERNEL_EVENT)
  const hasScore = scored('not_scored') < cases.length
  return {
    summary: [
      say('heading', { count: cases.length }),
      ...(hasScore
        ? [
            say('foundCount', { count: scored('found') }),
            say('missedCount', { count: scored('missed') }),
          ]
        : [say('notScored')]),
      ...(hasScore && scored('not_scored') > 0
        ? [say('notScoredCount', { count: scored('not_scored') })]
        : []),
      ...(scored('not_counted') > 0
        ? [say('notCountedCount', { count: scored('not_counted') })]
        : []),
    ],
    notices: [
      ...(keyNewerThanRun ? [say('keyNewerThanRun', { date: key.keyDate.slice(0, 10) })] : []),
      ...(score.problem === null ? [] : [score.problem]),
      ...(unrouted === 1 ? [say('unroutedProof')] : []),
      ...(unrouted > 1 ? [say('unroutedProofs', { count: unrouted })] : []),
      ...(lost > 0 ? [say('kernelRecordsLost', { count: lost })] : []),
    ],
    cases,
  }
}

/** The key's own answer; null when the key has no such flaw. */
export function knownCaseOf(
  run: RunRecords,
  versions: readonly AnswerKey[],
  caseId: string,
): { readonly known: KnownCase; readonly cases: readonly KnownCase[] } | null {
  const { cases } = pickKey(versions, { keyCommit: readScore(run).keyCommit, startedAt: null }).key
  const known = cases.find(own => own.caseId === caseId)
  return known ? { known, cases } : null
}

const isText = (body: string): boolean => !/[\0\uFFFD]/.test(body)
const textBody = (text: string, note: string | null = null): SavedBody =>
  isText(text) ? { kind: 'text', text, note } : { kind: 'none', reason: say('bodyNotText') }

/** One request on the flaw's exact route, with both bodies; null for any other. */
export function knownVulnExchange(
  run: RunRecords,
  cases: readonly KnownCase[],
  caseId: string,
  exchangeId: string,
): KnownVulnExchange | null {
  const facts = new RunFacts(run, cases)
  const [exchange] = facts.exchanges(exchangeId) ?? []
  if (exchange === undefined || !facts.casesOf(exchange).has(caseId)) return null
  const row = facts.db.prepare('SELECT * FROM broker_exchanges WHERE id = ?').get(exchangeId)!
  const requestId = textOrNull(row.req_body_artifact_id)
  const responseId = textOrNull(row.body_artifact_id)
  const requestText = requestId === null ? null : facts.artifact(requestId)
  const responseText = responseId === null ? null : facts.artifact(responseId)
  const preview = textOrNull(row.body_preview)
  const none = (reason: string): SavedBody => ({ kind: 'none', reason })
  return {
    route: routeText(exchange.method, exchange.target),
    status: exchange.status,
    request:
      requestText !== null
        ? textBody(requestText)
        : none(say(requestId === null ? 'noRequestBodyRecord' : 'bodyFileMissing')),
    response:
      responseText !== null
        ? textBody(responseText)
        : preview !== null
          ? textBody(preview, say('bodyFirstPart'))
          : none(say(emptyOrLost(responseId, row.body_preview))),
  }
}

/** Kovo saves a response without a body as an empty text and no file. */
function emptyOrLost(artifactId: string | null, preview: unknown) {
  if (artifactId !== null) return 'bodyFileMissing'
  return preview === '' ? 'emptyResponseBody' : 'noResponseBodyRecord'
}
