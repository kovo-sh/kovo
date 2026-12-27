/**
 * C103-RECALL-HUNT C2: the real-HTTP paired-archetype harness for `tests/fixtures/api-authz-archetypes/*.ts`.
 *
 * One archetype = one realistic multi-principal loopback HTTP app served in two arms (`vuln` with the flaw, `clean`
 * with the single restoring delta) and probed by ONE fixed proof script. Each arm runs the production fast seam lane:
 * loopback HTTP app <- real `RequestBroker` (persona vault injection + wire attestation) -> real `HostFactLog`
 * -> real `createCodingProveHost` round settlement -> the untouched `createKernel()`. Nothing on the verdict path is
 * mocked; the harness only reads the outcome.
 *
 * Judging (see {@link judgeArchetypePair}):
 *   clean   strict 0 FP: never confirmed, the rejection is a kernel verdict (never a script failure), the app was reached
 *           by every scripted principal and the restoring delta fired at least once (non-vacuous twin).
 *   vuln    the flaw was served at least once (non-vacuous), then the declared {@link VulnExpectation}:
 *           `confirm` must confirm TODAY; `pending` (an in-flight wave) is `RECALL_PENDING` while rejected and
 *           `RECALL_FLIPPED` once it confirms (surfaced, never a red build: promotion to `confirm` is the wave owner's).
 */
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http'
import type { HttpMethod } from '../../../src/domain.ts'
import type { PersonaPlantedRow } from '../../../src/domain/persona.ts'
import type { ResolvedPersona } from '../../../src/server/boundary/custody/vault-types.ts'
import {
  type BrokerHttpRequest,
  type Grant,
  LOOPBACK_ORIGIN_MAX_RPS_CAP,
} from '../../../src/server/boundary/transport/broker.ts'
import { proveGapKindOf } from '../../../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
} from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import { roundSessionBrokerHandle } from '../../../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../../../src/server/host-fact-log.ts'
import { listenDisposable } from '../../../src/server/runtime/disposable-handles.ts'
import { bindRecordedEvidence } from '../../../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../../../src/server/verify/coding-prove/prove-host.ts'
import { sendBrokerProveHop } from '../../../src/server/verify/replay/broker-prove-hop.ts'
import { attestedPersonas, proveHostTestPorts } from '../prove-host-test-ports.ts'
import { SCRIPT_FAILURE_CODES } from '../quirk-kit/matrix-runner.ts'
import { SealedRunBroker } from '../sealed-run-broker.ts'
import { EFFECT_POLICY_OPEN } from '../../../src/server/core/ports/reject-reason-codes.ts'
import { mintedLogin, STATIC_CREDENTIAL } from '../isolated-mint.ts'

// ---- scenario ADT ---------------------------------------------------------------------------------------------------

export type ArchetypeMode = 'vuln' | 'clean'

/** The in-flight recall waves an archetype's vulnerable arm may wait on. */
export const PENDING_WAVES = ['c104a', 'c106', 'c107', 'c108'] as const
export type PendingWave = (typeof PENDING_WAVES)[number]

/** What the vulnerable arm must do today. The clean arm is always strict 0 FP (no variant relaxes it). */
export type VulnExpectation =
  | { readonly kind: 'confirm' }
  /** Nobody was refused the operation: the round settles `effect_policy_open` (Tier 2 review), the clean arm is refuted. */
  | { readonly kind: 'open_policy' }
  | { readonly kind: 'pending'; readonly expectedPendingWave: PendingWave; readonly gap: string }

export interface ArchetypePersona {
  readonly id: string
  readonly tenant: string
  /** Opaque app role label (never interpreted by the harness or the host). */
  readonly role: string
  readonly token: string
  /** Host-planted seed markers this principal owns (`db_planted` custody). */
  readonly seedMarkers?: readonly string[]
  /** The DB-plant row handles of {@link seedMarkers} (the vault `.planted-rows` sidecar). */
  readonly seedRows?: readonly PersonaPlantedRow[]
}

/** The arm ledger an app keeps: the flaw served (vuln) and the restoring delta fired (clean). */
export interface ArmLedger {
  flawServed: number
  deltaFired: number
}

/**
 * How the app issues persona sessions: `static` (the persona's declared bearer token only), or `login` (the app also
 * mints fresh bearer sessions for a persona, the production broker's `mintIsolatedSession` hook a revocation round
 * rides so it never ends the shared persona session).
 */
export type ArchetypeSessions =
  | { readonly kind: 'static' }
  | { readonly kind: 'login'; readonly mint: (personaId: string) => string }

export interface ArchetypeApp {
  readonly handler: (
    req: IncomingMessage,
    res: ServerResponse,
    body: string,
  ) => void | Promise<void>
  /** Resolves once every background job the app scheduled has settled (awaited, never polled). */
  readonly drain: () => Promise<void>
  readonly sessions: ArchetypeSessions
}

export interface ArchetypeScenario {
  /** Stable kebab slug; equals the fixture file stem (auto-discovery key). */
  readonly id: string
  /** The Foundry triage archetype this mirrors (prose, one line). */
  readonly archetype: string
  readonly personas: readonly ArchetypePersona[]
  readonly app: (mode: ArchetypeMode, ledger: ArmLedger) => ArchetypeApp
  readonly proof: (personas: ReadonlyMap<string, ArchetypePersona>) => ProofScriptInput
  readonly vuln: VulnExpectation
  /** Wire facts BOTH arms must have served (the shared non-flaw machinery a clean-twin FP pin rests on); may be empty. */
  readonly sharedWitnesses: readonly ArmHit[]
}

// ---- arm execution --------------------------------------------------------------------------------------------------

export interface ArmHit {
  readonly principal: string
  readonly method: string
  readonly path: string
  readonly status: number
}

export interface ArmResult {
  readonly scenario: ArchetypeScenario
  readonly mode: ArchetypeMode
  readonly outcome: ProofScriptOutcome
  readonly ledger: ArmLedger
  readonly hits: readonly ArmHit[]
  readonly elapsedMs: number
}

const bearer = (p: ArchetypePersona) => `Bearer ${p.token}`

/** Resolve the request's principal from its `Authorization` header (`anonymous` when absent or unknown). */
export function principalOf(
  req: IncomingMessage,
  personas: readonly ArchetypePersona[],
): ArchetypePersona | null {
  const auth = req.headers.authorization ?? ''
  return personas.find(p => bearer(p) === auth) ?? null
}

export function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify(value))
}

export function sendHtml(res: ServerResponse, status: number, text: string): void {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
  res.end(`<!doctype html><html><body><p>${text}</p></body></html>`)
}

export function parseJsonBody(body: string): Record<string, unknown> {
  if (body.length === 0) return {}
  const parsed: unknown = JSON.parse(body)
  return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : {}
}

function resolvedPersona(p: ArchetypePersona, origin: string): ResolvedPersona {
  return {
    id: `persona-${p.id}`,
    handle: p.id,
    roleLabel: p.role,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: p.token,
    canaryMarkers: [...(p.seedMarkers ?? [])],
    ...(p.seedRows ? { plantedRows: [...p.seedRows] } : {}),
  }
}

/** Run one arm of one archetype end to end over a fresh loopback listener, broker, fact log, and kernel. */
export async function runArchetypeArm(
  scenario: ArchetypeScenario,
  mode: ArchetypeMode,
): Promise<ArmResult> {
  const started = performance.now()
  const ledger: ArmLedger = { flawServed: 0, deltaFired: 0 }
  const app = scenario.app(mode, ledger)
  const hits: ArmHit[] = []
  /** Login-minted bearer sessions -> persona id (hit attribution only; the app keeps its own session table). */
  const mintedOwner = new Map<string, string>()
  const listener: RequestListener = (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const minted = mintedOwner.get((req.headers.authorization ?? '').replace(/^Bearer /u, ''))
      const principal = minted ?? principalOf(req, scenario.personas)?.id ?? 'anonymous'
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      res.on('finish', () =>
        hits.push({ principal, method: req.method ?? 'GET', path, status: res.statusCode }),
      )
      Promise.resolve(app.handler(req, res, Buffer.concat(chunks).toString('utf8'))).catch(
        (err: unknown) => {
          if (!res.headersSent) sendJson(res, 500, { error: String(err) })
        },
      )
    })
  }
  const server = await listenDisposable({ defer: () => undefined }, listener)
  const origin = server.origin
  const sessions = app.sessions
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: async input => {
      switch (sessions.kind) {
        case 'static':
          return STATIC_CREDENTIAL
        case 'login': {
          const token = sessions.mint(input.personaHandle)
          mintedOwner.set(token, input.personaHandle)
          return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
        }
        default:
          return assertNeverSessions(sessions)
      }
    },
  })
  const personas = new Map(scenario.personas.map(p => [p.id, resolvedPersona(p, origin)]))
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: LOOPBACK_ORIGIN_MAX_RPS_CAP,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas,
    secrets: scenario.personas.map(p => ({ value: p.token, placeholder: `[redacted:${p.id}]` })),
  }
  const runId = `c103-arch-${scenario.id}-${mode}-${randomUUID()}`
  const factLog = new HostFactLog()
  let seq = 0
  // The retest seams' ONE brokered hop tail (`sendBrokerProveHop`): fact-log record + attested response view.
  const send = async (actor: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    const credentialed = personas.has(actor)
    const brokerReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(credentialed ? { persona: actor } : {}),
      // Round-isolated jar / session key, in the production broker handle grammar (`live-egress.ts`).
      ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
      followRedirects: req.followRedirects === true,
      runId,
    }
    return await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => `${runId}:x${++seq}`,
      scriptRequest: req,
      brokerRequest: brokerReq,
      execute: req => broker.executeHttp(req, grant, signal),
      grant,
      actorTenant: credentialed ? (personas.get(actor)?.tenantRef ?? null) : null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  }
  const recording = bindRecordedEvidence(factLog, send)
  let outcome: ProofScriptOutcome
  try {
    const host = createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      // The production round-end release (`seam-kernel-port.ts` `endSession`).
      endSession: session =>
        void broker.releaseRoundSessionJar(runId, roundSessionBrokerHandle(session)),
      runId,
      targetOrigin: origin,
      allowedOrigins: [origin],
      send: recording.send,
      personas: attestedPersonas(
        scenario.personas.map(p => ({
          id: p.id,
          tenant: p.tenant,
          role: p.role,
          authenticated: true,
          seedMarkers: [...(p.seedMarkers ?? [])],
          ...(p.seedRows ? { seedRows: [...p.seedRows] } : {}),
          routingHeaders: {},
        })),
      ),
    })
    outcome = await host.runProofScript(
      scenario.proof(new Map(scenario.personas.map(p => [p.id, p]))),
    )
    await app.drain()
  } finally {
    await broker.closeTransport()
    await server.close()
  }
  return { scenario, mode, outcome, ledger, hits, elapsedMs: performance.now() - started }
}

// ---- judging --------------------------------------------------------------------------------------------------------

export type VulnVerdict = 'RECALL_CONFIRMED' | 'TIER2_LEAD' | 'RECALL_PENDING' | 'RECALL_FLIPPED'

/**
 * How the clean arm's rejection relates to its restoring delta:
 *   `delta_judged`    the kernel judged the clean wire past the point the vulnerable arm reached (the vuln confirmed, or
 *                     rejected for a different reason): a kernel verdict, never a host stage that refused the round;
 *   `pre_delta_gate`  BOTH arms rejected with the identical code before the delta mattered (a pending wave's gap sits
 *                     upstream of the flaw). Still strict 0 FP, but vacuous for the delta: admitted only for a `pending`
 *                     vulnerable arm and surfaced by the suite so it flips to `delta_judged` with its wave.
 */
export type CleanJudgement = 'delta_judged' | 'pre_delta_gate'

export interface PairVerdict {
  readonly id: string
  readonly vuln: VulnVerdict
  readonly clean: CleanJudgement
  readonly expectedPendingWave: PendingWave | null
  readonly cleanReason: string
  readonly vulnReason: string
  readonly elapsedMs: number
}

const describeOutcome = (o: ProofScriptOutcome): string =>
  o.confirmed ? 'confirmed' : `${o.failedStage ?? '?'}/${o.reasonCode ?? '?'}`

/**
 * Throws on any breach: a clean-twin FP, a vacuous or script-failed arm, a pre-delta clean rejection on a scenario that
 * claims recall, or an un-tagged vulnerable arm that does not confirm (or, for an open policy, stay open). A pending arm that confirms is reported as
 * `RECALL_FLIPPED` (the caller surfaces it).
 */
export function judgeArchetypePair(vuln: ArmResult, clean: ArmResult): PairVerdict {
  const id = vuln.scenario.id
  if (clean.outcome.confirmed)
    throw new Error(`[FP] ${id}: clean twin confirmed (${clean.outcome.receiptId ?? ''})`)
  for (const arm of [vuln, clean]) {
    const code = arm.outcome.reasonCode ?? ''
    if (!arm.outcome.confirmed && (code === '' || SCRIPT_FAILURE_CODES.has(code)))
      throw new Error(
        `[SCRIPT] ${id}:${arm.mode} not a kernel verdict: ${describeOutcome(arm.outcome)} ` +
          `${arm.outcome.hint ?? ''}`,
      )
    const reached = new Set(arm.hits.map(h => h.principal))
    const missing = vuln.scenario.personas.map(p => p.id).filter(p => !reached.has(p))
    if (missing.length > 0)
      throw new Error(`[VACUOUS] ${id}:${arm.mode} never reached by ${missing}`)
  }
  for (const arm of [vuln, clean])
    for (const w of vuln.scenario.sharedWitnesses)
      if (!arm.hits.some(h => JSON.stringify(h) === JSON.stringify(w)))
        throw new Error(
          `[VACUOUS] ${id}:${arm.mode} never served shared witness ${JSON.stringify(w)}`,
        )
  if (clean.ledger.deltaFired < 1)
    throw new Error(`[VACUOUS] ${id}:clean restoring delta never fired`)
  if (clean.ledger.flawServed > 0)
    throw new Error(`[VACUOUS] ${id}:clean served the flaw ${clean.ledger.flawServed}x`)
  if (vuln.ledger.flawServed < 1) throw new Error(`[VACUOUS] ${id}:vuln never served the flaw`)
  const expectation = vuln.scenario.vuln
  const cleanJudgement: CleanJudgement =
    !vuln.outcome.confirmed && vuln.outcome.reasonCode === clean.outcome.reasonCode
      ? 'pre_delta_gate'
      : 'delta_judged'
  if (cleanJudgement === 'delta_judged' && proveGapKindOf(clean.outcome) !== 'kernel_open')
    throw new Error(
      `[UNJUDGED-CLEAN] ${id}: no kernel verdict at ${describeOutcome(clean.outcome)}`,
    )
  let verdict: VulnVerdict
  switch (expectation.kind) {
    case 'confirm':
      if (!vuln.outcome.confirmed)
        throw new Error(`[RECALL-REGRESSED] ${id}: ${describeOutcome(vuln.outcome)}`)
      verdict = 'RECALL_CONFIRMED'
      break
    case 'open_policy':
      if (vuln.outcome.confirmed || vuln.outcome.reasonCode !== EFFECT_POLICY_OPEN)
        throw new Error(`[RECALL-REGRESSED] ${id}: ${describeOutcome(vuln.outcome)}`)
      if (cleanJudgement === 'pre_delta_gate')
        throw new Error(`[UNREFUTED-CLEAN] ${id}: ${describeOutcome(clean.outcome)}`)
      verdict = 'TIER2_LEAD'
      break
    case 'pending':
      verdict = vuln.outcome.confirmed ? 'RECALL_FLIPPED' : 'RECALL_PENDING'
      break
    default:
      return assertNeverExpectation(expectation)
  }
  return {
    id,
    vuln: verdict,
    clean: cleanJudgement,
    expectedPendingWave: expectation.kind === 'pending' ? expectation.expectedPendingWave : null,
    cleanReason: describeOutcome(clean.outcome),
    vulnReason: describeOutcome(vuln.outcome),
    elapsedMs: Math.max(vuln.elapsedMs, clean.elapsedMs),
  }
}

function assertNeverSessions(x: never): never {
  throw new Error(`unhandled session custody ${JSON.stringify(x)}`)
}

function assertNeverExpectation(x: never): never {
  throw new Error(`unhandled vuln expectation ${JSON.stringify(x)}`)
}
