import { randomUUID } from 'node:crypto'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import { recordBrokerExchange } from '../exec-exchange.ts'
import { adoptOwnScopeAdmissions } from '../run-revision-ownership.ts'
import { runPhase0Recon } from '../../discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../../discovery/providers/runtime-spec-discovery.ts'
import { getRunWireCatalog, type WireTemplateCatalog } from '../../engine/wire-template-catalog.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import type { MountPrefixEvidence } from '../../core/url/mount-prefix.ts'
import type { Phase0ActiveDiscoveryHandoff } from '../../discovery/providers/phase0/types.ts'
import {
  applyDiscoveredSubdomainsToRun,
  discoverSubdomainsForOrigins,
} from '../../discovery/surface/subdomain-discovery.ts'
import {
  recordSkippedStep,
  type SurfaceMapTimeline,
} from '../../discovery/providers/phase0/surface-map-trace.ts'
import { StepAttempt } from '../../observability/run-timeline-tracer.ts'
import { redact } from '../../redact.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import {
  emitPreconditionUnmet,
  noteLifecycleWarning,
  recordPhase0TransportDead,
  type Active,
  type CoordinatorTask,
  type ExecReconPlannerHost,
  type PlannerRunState,
} from './exec-recon-planner-state.ts'

type Phase0Grant = Pick<ReturnType<ExecReconPlannerHost['buildGrant']>, 'grant' | 'secrets'>
/** Assignment/grant context `runStandalonePhase0` lends Phase-0 so it runs inside its threat-model worker. */
export type Phase0Context = Phase0Grant & {
  job: Active
  claimed: Assignment
  approvedOrigins: Set<string>
  approvedAssets: Run['candidates']
  reposDir: string | undefined
}
/** `phase0RootExchanges`: root `GET /` exchanges recorded by Phase-0, reused by the baseline capture. */
export type Phase0Outcome = Phase0Grant & {
  freshRun: ReturnType<Store['run']>
  phase0RootExchanges: Map<string, BrokerExchangeResult>
}

/** Live wire statuses that attest a route exists (`2xx`, RFC 9110 `401` / `403`); a `404` never does. */
const isLiveRouteStatus = (status: number): boolean =>
  (status >= 200 && status < 300) || status === 401 || status === 403

/**
 * The hand-off with each live origin's mount-prefix evidence completed from host-attested, non-secret facts: the
 * same-origin pathnames of every persona's login URL, verify path and liveness-calibration URL (`auth_path`; query
 * dropped, never a credential) and the live (`2xx` / `401` / `403`) wire-catalog paths on that origin (`live_shape`).
 */
function withObservedMountEvidence(
  handoff: Phase0ActiveDiscoveryHandoff,
  personas: readonly ResolvedPersona[],
  catalog: WireTemplateCatalog | undefined,
): Phase0ActiveDiscoveryHandoff {
  const live = catalog && !catalog.disposed ? catalog : null
  const observedPathsByOrigin = Object.fromEntries(
    handoff.liveOrigins.map(origin => {
      const authPaths = personas.flatMap(p =>
        [p.loginConfig?.loginUrl, p.loginConfig?.verifyPath, p.livenessCalibration?.url].flatMap(
          u => {
            if (typeof u !== 'string' || !URL.canParse(u, origin)) return []
            const url = new URL(u, origin)
            return url.origin === origin ? [url.pathname] : []
          },
        ),
      )
      const liveShapes = (live?.list({ origin }) ?? [])
        .filter(ex => isLiveRouteStatus(ex.responseStatus))
        .map(ex => ex.path)
      const evidence: MountPrefixEvidence[] = [
        ...(handoff.observedPathsByOrigin[origin] ?? []),
        ...authPaths.map(path => ({ kind: 'auth_path' as const, path })),
        ...liveShapes.map(path => ({ kind: 'live_shape' as const, path })),
      ]
      return [origin, evidence]
    }),
  )
  return { ...handoff, observedPathsByOrigin }
}

/** Phase-0 pool order: persona-allowlisted origins, then project seeds, then the rest (stable), so authenticated crawling starts first and a hanging tail host cannot starve it. */
export function prioritizePhase0Origins(
  origins: readonly string[],
  personaOrigins: readonly string[],
  seeds: readonly string[],
): string[] {
  const rank = (o: string) => (personaOrigins.includes(o) ? 0 : seeds.includes(o) ? 1 : 2)
  return [...origins].sort((a, b) => rank(a) - rank(b))
}

/** Sort personas lowest-privilege-first via `classifyPersonaPrivilege`, preserving configured order (`configIndex` ASC). */
export function sortPersonasLowPrivFirst<
  T extends {
    handle: string
    roleLabel?: string
    tenantRef?: string | null
    privilege?: string | null
    configIndex?: number
  },
>(personas: readonly T[]): T[] {
  return personas
    .map((persona, idx) => ({
      persona,
      rank: classifyPersonaPrivilege({
        handle: persona.handle,
        roleLabel: persona.roleLabel,
        tenantRef: persona.tenantRef,
        privilege: persona.privilege,
      }).rank,
      configIndex:
        typeof persona.configIndex === 'number' && Number.isFinite(persona.configIndex)
          ? persona.configIndex
          : idx,
    }))
    .sort((a, b) => a.rank - b.rank || a.configIndex - b.configIndex)
    .map(entry => entry.persona)
}

/** One attempt at the timeline's surface-mapping step. */
export const openSurfaceMapTimeline = (
  storage: Store,
  runId: string,
  scrub: (text: string) => string,
): SurfaceMapTimeline => ({ attempt: new StepAttempt(storage, runId, 'surface_map'), scrub })

type ServedSpecs = Awaited<ReturnType<typeof runRuntimeDeclaredSpecDiscovery>>

/** The timeline's view of runtime spec discovery: counts, early stops and limits, never a served path or body. */
function servedSpecsDetail(served: ServedSpecs) {
  const total = (key: 'endpoints' | 'params') => served.specs.reduce((sum, s) => sum + s[key], 0)
  return {
    kind: 'served_specs_checked' as const,
    result: {
      kind: 'ran' as const,
      originCount: served.originsProbed,
      requestCount: served.requestsUsed,
      transportErrorCount: served.transportErrors,
      specCount: served.specs.length,
      endpointCount: total('endpoints'),
      parameterCount: total('params'),
      stops: served.stops.map(({ origin, reason }) => ({ origin, reason })),
      warnings: [
        ...served.truncations.map(
          t =>
            `${t.category} limit ${t.cap} reached on ${t.origin ?? 'the run'} (needed ${t.observed})`,
        ),
        ...served.specs.flatMap(s =>
          s.truncations.length > 0
            ? [`a spec served by ${s.origin} hit ${s.truncations.length} extraction limit(s)`]
            : [],
        ),
      ],
    },
  }
}

/**
 * Phase-0 deterministic surface discovery (CT/DNS subdomain admission, `runPhase0Recon` root probes,
 * runtime-declared spec discovery) inside the caller's claimed `threat_model` worker. Idempotent on
 * `phase0CompletedAt`, so a resumed run never maps twice. The host acts ONLY on `transport_dead` origins (recorded
 * for breaker seeding + the `$0` preflight); every other origin (401 / 403 roots included) stays live.
 */
export async function runPhase0InWorker(
  host: ExecReconPlannerHost,
  state: PlannerRunState,
  run: Run,
  task: CoordinatorTask,
  ctx: Phase0Context,
): Promise<Phase0Outcome> {
  let freshRun = host.storage.run(run.id),
    { grant, secrets } = ctx
  const { job, claimed, approvedOrigins, approvedAssets, reposDir } = ctx
  // Zero-LLM Phase-0 deterministic surface mapper (runs before LLM Turn 1)
  const phase0RootExchanges = new Map<string, BrokerExchangeResult>()
  if (!freshRun.phase0CompletedAt && approvedOrigins.size > 0 && host.authorize(job)) {
    const timeline = openSurfaceMapTimeline(host.storage, freshRun.id, text =>
      redact(text, secrets),
    )
    // Passive CT-log + live DNS subdomain discovery for public origins. `discoverSubdomainsForOrigins` (seeds) and
    // `applyDiscoveredSubdomainsToRun` (admission) own the PSL / shared-PaaS / SaaS / CNAME scope boundary; the
    // planner only withholds assets already attested third-party (operator flag or recorded external DNS alias).
    if (
      freshRun.sourceMode !== 'prepared' &&
      freshRun.capabilityTier > 0 &&
      host.storage.project(freshRun.projectId).environment === 'public'
    ) {
      try {
        await timeline.attempt.trace({
          atom: { kind: 'subdomains_found' },
          run: async () => {
            const firstPartyOrigins = [...approvedOrigins].filter(origin => {
              const asset = approvedAssets.find(a => a.origin === origin)
              return !asset?.thirdParty && !asset?.dnsSource?.externalAliases?.length
            })
            const subResult = await discoverSubdomainsForOrigins(firstPartyOrigins, {
              signal: task.controller.signal,
            })
            const applied =
              subResult.queriedApexes.length > 0
                ? applyDiscoveredSubdomainsToRun(
                    host.storage,
                    freshRun.id,
                    subResult,
                    approvedOrigins,
                  )
                : { admitted: [] }
            if (applied.admitted.length > 0) {
              for (const cand of applied.admitted) {
                job.origins.add(cand.origin)
                if (!approvedAssets.some(a => a.origin === cand.origin)) approvedAssets.push(cand)
              }
              freshRun = host.storage.run(freshRun.id)
              adoptOwnScopeAdmissions(task, applied.admitted.length, freshRun) // own admit != supersede
              const refreshed = host.buildGrant(job, freshRun, approvedOrigins)
              grant = refreshed.grant
              secrets = refreshed.secrets
            }
            return { subResult, admittedCount: applied.admitted.length }
          },
          succeeded: ({ subResult, admittedCount }) => ({
            kind: 'subdomains_found',
            result: {
              kind: 'ran',
              queriedDomainCount: subResult.queriedApexes.length,
              discoveredCount: subResult.discovered.length,
              admittedCount,
              warnings: subResult.warnings.map(timeline.scrub),
            },
          }),
          failed: () => null,
          scrub: timeline.scrub,
        })
      } catch (err) {
        if (task.controller.signal.aborted) throw err
        // Passive CT discovery is advisory: surface the failure and continue Phase-0 on the approved roots.
        noteLifecycleWarning(host.storage, freshRun.id, 'phase0.subdomainDiscovery', err)
      }
    } else {
      const live = freshRun.sourceMode !== 'prepared' && freshRun.capabilityTier > 0
      recordSkippedStep(
        timeline,
        'subdomains_found',
        live ? 'not_public_target' : 'live_requests_not_allowed',
      )
    }
    try {
      const phase0Browser = freshRun.capabilityTier >= 2 ? host.browser : undefined
      if (!phase0Browser) {
        const firstOrigin = [...approvedOrigins][0] ?? 'run'
        emitPreconditionUnmet(host.storage, state, freshRun.id, {
          dedupeKey: `phase0:browser:${freshRun.capabilityTier}`,
          origin: firstOrigin,
          precondition: freshRun.capabilityTier < 2 ? 'tier' : 'browser',
          vulnClass: 'dom-xss',
          required: freshRun.capabilityTier < 2 ? 'tier>=2' : 'browser_available',
          observed:
            freshRun.capabilityTier < 2 ? `tier=${freshRun.capabilityTier}` : 'browser=unavailable',
          method: 'GET',
          route: '*',
          skippedCount: Math.max(1, approvedOrigins.size),
          source: 'planner.phase0_browser_crawl',
        })
      }
      const onExchange = (ex: BrokerExchangeResult): string => {
        if (ex.method === 'GET' && ex.pathAndQuery === '/' && !phase0RootExchanges.has(ex.origin))
          phase0RootExchanges.set(ex.origin, ex)
        const savedId = recordBrokerExchange(host.storage, freshRun, claimed.id, ex, secrets).id
        const catalog = getRunWireCatalog(freshRun.id)
        if (catalog && !catalog.disposed) {
          // Every broker-bounded body + its raw `Content-Type` (in `responseHeaders`) reaches the catalog: no
          // media-type allowlist, no byte sniffer; the catalog's protocol decoders own interpretation.
          catalog.record({
            origin: ex.origin,
            method: ex.method,
            path: ex.pathAndQuery,
            requestHeaders: ex.reqHeaders ?? {},
            responseStatus: ex.status,
            responseHeaders: ex.respHeaders ?? {},
            ...(ex.body ? { responseBody: ex.body } : {}),
            personaLabel: ex.personaHandle?.trim() || 'anon',
            hostExchangeId: savedId,
            secrets,
          })
        }
        return savedId
      }
      const reconResult = await runPhase0Recon({
        storage: host.storage,
        runId: freshRun.id,
        scopeRevision: freshRun.scopeRevision,
        tier: freshRun.capabilityTier,
        origins: prioritizePhase0Origins(
          [...approvedOrigins],
          [...(grant.personas?.values() ?? [])].flatMap(p => p.originAllowlist),
          host.storage.project(freshRun.projectId).seeds,
        ),
        budgetRequests: freshRun.budgetRequests,
        reposDir,
        personas: sortPersonasLowPrivFirst([...(grant.personas?.values() ?? [])]).map(
          p => p.handle,
        ),
        broker: host.broker,
        browser: phase0Browser ?? null,
        grant,
        signal: task.controller.signal,
        assignmentId: claimed.id,
        onExchange,
        timeline,
      })
      // Host acts ONLY on transport_dead (breaker seeding + `$0` preflight); 401 / 403 / 52x roots stay live.
      recordPhase0TransportDead(state, freshRun.id, reconResult.skippedDeadHosts, approvedOrigins)
      // Post-approval active discovery: runs only after passive Phase-0 (one root probe per origin) completed, on
      // its live origins (`approved \ transport_dead`), continuing the shared pre-pass request ledger. A resume
      // past phase0CompletedAt skips it.
      if (!task.controller.signal.aborted) {
        await timeline.attempt.trace({
          atom: { kind: 'served_specs_checked' },
          run: () =>
            runRuntimeDeclaredSpecDiscovery({
              storage: host.storage,
              runId: freshRun.id,
              scopeRevision: freshRun.scopeRevision,
              tier: freshRun.capabilityTier,
              budgetRequests: freshRun.budgetRequests,
              broker: host.broker,
              grant,
              signal: task.controller.signal,
              assignmentId: claimed.id,
              onExchange,
              handoff: withObservedMountEvidence(
                reconResult.activeDiscovery,
                [...(grant.personas?.values() ?? [])],
                getRunWireCatalog(freshRun.id),
              ),
            }),
          succeeded: servedSpecsDetail,
          failed: () => null,
          scrub: timeline.scrub,
        })
      }
    } catch (err) {
      if (task.controller.signal.aborted) throw err
      // A Phase-0 failure never blocks the threat model: surface it and continue from the approved roots.
      noteLifecycleWarning(host.storage, freshRun.id, 'phase0.recon', err)
    }
  }
  return { freshRun, grant, secrets, phase0RootExchanges }
}

/** Claim a leased `threat_model` assignment over all approved origins; its job is active until `scope` ends. */
export function claimThreatModelWorker(
  scope: TeardownHost,
  host: ExecReconPlannerHost,
  run: Run,
  approvedAssets: Run['candidates'],
  task: CoordinatorTask,
  title: string,
  summary: string,
): { claimed: Assignment; job: Active } {
  const origins = [...new Set(approvedAssets.map(a => a.origin))]
  const worker = host.storage.makeWorker(run, 'threat_model', approvedAssets[0], title, summary, {
    sourceOrigins: origins,
  })
  const claimed = host.storage.updateWorker(worker.id, {
    status: 'running',
    lease: randomUUID(),
    leaseExpiresAt: Date.now() + 10 * 60_000,
  })!
  const job = host.active.admit(scope, { assignment: claimed }, origins, {
    controller: task.controller,
    holdsWorkerSlot: true,
  })
  return { claimed, job }
}
