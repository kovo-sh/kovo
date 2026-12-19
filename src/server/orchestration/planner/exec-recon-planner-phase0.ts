import { randomUUID } from 'node:crypto'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import { recordBrokerExchange } from '../exec-exchange.ts'
import { adoptOwnScopeAdmissions } from '../run-revision-ownership.ts'
import { runPhase0Recon } from '../../discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../../discovery/providers/runtime-spec-discovery.ts'
import { getRunWireCatalog } from '../../engine/wire-template-catalog.ts'
import {
  applyDiscoveredSubdomainsToRun,
  discoverSubdomainsForOrigins,
} from '../../discovery/surface/subdomain-discovery.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import {
  ExecReconPlannerState,
  type Active,
  type CoordinatorTask,
  type ExecReconPlannerHost,
} from './exec-recon-planner-state.ts'

type Phase0Grant = Pick<ReturnType<ExecReconPlannerHost['buildGrant']>, 'grant' | 'secrets'>
/** Assignment/grant context `runStandalonePhase0` lends Phase-0 so it runs inside its threat-model worker. */
type Phase0Context = Phase0Grant & {
  job: Active
  claimed: Assignment
  approvedOrigins: Set<string>
  approvedAssets: Run['candidates']
  reposDir: string | undefined
}
/** `phase0RootExchanges`: root `GET /` exchanges recorded by Phase-0, reused by the baseline capture. */
type Phase0Outcome = Phase0Grant & {
  freshRun: ReturnType<Store['run']>
  phase0RootExchanges: Map<string, BrokerExchangeResult>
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

/** Phase-0 deterministic surface-discovery layer of the `ExecReconPlanner` class chain. */
export abstract class ExecReconPlannerPhase0 extends ExecReconPlannerState {
  /**
   * Phase-0 deterministic surface discovery (CT/DNS subdomain admission, `runPhase0Recon` root probes,
   * runtime-declared spec discovery). Idempotent on `phase0CompletedAt`, so a resumed run never maps twice.
   * The host acts ONLY on `transport_dead` origins (recorded for breaker seeding + the `$0` preflight); every
   * other origin (401 / 403 roots included) stays live. Without `ctx` it claims its own `threat_model` worker.
   */
  async runPhase0IfNeeded(run: Run, task: CoordinatorTask): Promise<void>
  async runPhase0IfNeeded(
    run: Run,
    task: CoordinatorTask,
    ctx: Phase0Context,
  ): Promise<Phase0Outcome>
  async runPhase0IfNeeded(
    run: Run,
    task: CoordinatorTask,
    ctx?: Phase0Context,
  ): Promise<Phase0Outcome | void> {
    if (!ctx) return this.runStandalonePhase0(run, task)
    let freshRun = this.storage.run(run.id),
      { grant, secrets } = ctx
    const { job, claimed, approvedOrigins, approvedAssets, reposDir } = ctx
    // Zero-LLM Phase-0 deterministic surface mapper (runs before LLM Turn 1)
    const phase0RootExchanges = new Map<string, BrokerExchangeResult>()
    if (!freshRun.phase0CompletedAt && approvedOrigins.size > 0 && this.host.authorize(job)) {
      // Passive CT-log + live DNS subdomain discovery for public origins. `discoverSubdomainsForOrigins` (seeds) and
      // `applyDiscoveredSubdomainsToRun` (admission) own the PSL / shared-PaaS / SaaS / CNAME scope boundary; the
      // planner only withholds assets already attested third-party (operator flag or recorded external DNS alias).
      if (
        freshRun.sourceMode !== 'prepared' &&
        freshRun.capabilityTier > 0 &&
        this.storage.project(freshRun.projectId).environment === 'public'
      ) {
        try {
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
                  this.storage,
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
            freshRun = this.storage.run(freshRun.id)
            adoptOwnScopeAdmissions(task, applied.admitted.length, freshRun) // own admit != supersede
            const refreshed = this.host.buildGrant(job, freshRun, approvedOrigins)
            grant = refreshed.grant
            secrets = refreshed.secrets
          }
        } catch (err) {
          if (task.controller.signal.aborted) throw err
          // Passive CT discovery is advisory: surface the failure and continue Phase-0 on the approved roots.
          this.noteLifecycleWarning(freshRun.id, 'phase0.subdomainDiscovery', err)
        }
      }
      try {
        const phase0Browser = freshRun.capabilityTier >= 2 ? this.browser : undefined
        if (!phase0Browser) {
          const firstOrigin = [...approvedOrigins][0] ?? 'run'
          this.emitPreconditionUnmet(freshRun.id, {
            dedupeKey: `phase0:browser:${freshRun.capabilityTier}`,
            origin: firstOrigin,
            precondition: freshRun.capabilityTier < 2 ? 'tier' : 'browser',
            vulnClass: 'dom-xss',
            required: freshRun.capabilityTier < 2 ? 'tier>=2' : 'browser_available',
            observed:
              freshRun.capabilityTier < 2
                ? `tier=${freshRun.capabilityTier}`
                : 'browser=unavailable',
            method: 'GET',
            route: '*',
            skippedCount: Math.max(1, approvedOrigins.size),
            source: 'planner.phase0_browser_crawl',
          })
        }
        const onExchange = (ex: BrokerExchangeResult): string => {
          if (ex.method === 'GET' && ex.pathAndQuery === '/' && !phase0RootExchanges.has(ex.origin))
            phase0RootExchanges.set(ex.origin, ex)
          const savedId = recordBrokerExchange(this.storage, freshRun, claimed.id, ex, secrets).id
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
          storage: this.storage,
          runId: freshRun.id,
          scopeRevision: freshRun.scopeRevision,
          tier: freshRun.capabilityTier,
          origins: prioritizePhase0Origins(
            [...approvedOrigins],
            [...(grant.personas?.values() ?? [])].flatMap(p => p.originAllowlist),
            this.storage.project(freshRun.projectId).seeds,
          ),
          budgetRequests: freshRun.budgetRequests,
          reposDir,
          personas: sortPersonasLowPrivFirst([...(grant.personas?.values() ?? [])]).map(
            p => p.handle,
          ),
          broker: this.broker,
          browser: phase0Browser ?? null,
          grant,
          signal: task.controller.signal,
          assignmentId: claimed.id,
          onExchange,
        })
        // Host acts ONLY on transport_dead (breaker seeding + `$0` preflight); 401 / 403 / 52x roots stay live.
        this.recordPhase0TransportDead(freshRun.id, reconResult.skippedDeadHosts, approvedOrigins)
        // Post-approval active discovery: runs only after passive Phase-0 (one root probe per origin) completed, on
        // its live origins (`approved \ transport_dead`), continuing the shared pre-pass request ledger. A resume
        // past phase0CompletedAt skips it.
        if (!task.controller.signal.aborted) {
          await runRuntimeDeclaredSpecDiscovery({
            storage: this.storage,
            runId: freshRun.id,
            scopeRevision: freshRun.scopeRevision,
            tier: freshRun.capabilityTier,
            budgetRequests: freshRun.budgetRequests,
            broker: this.broker,
            grant,
            signal: task.controller.signal,
            assignmentId: claimed.id,
            onExchange,
            handoff: reconResult.activeDiscovery,
          })
        }
      } catch (err) {
        if (task.controller.signal.aborted) throw err
        // A Phase-0 failure never blocks the threat model: surface it and continue from the approved roots.
        this.noteLifecycleWarning(freshRun.id, 'phase0.recon', err)
      }
    }
    return { freshRun, grant, secrets, phase0RootExchanges }
  }

  /** Claim a leased `threat_model` assignment over all approved origins and register it as active. */
  protected claimThreatModelWorker(
    run: Run,
    approvedAssets: Run['candidates'],
    task: CoordinatorTask,
    title: string,
    summary: string,
  ): { claimed: Assignment; job: Active } {
    const origins = [...new Set(approvedAssets.map(a => a.origin))]
    const worker = this.storage.makeWorker(run, 'threat_model', approvedAssets[0], title, summary, {
      sourceOrigins: origins,
    })
    const claimed = this.storage.updateWorker(worker.id, {
      status: 'running',
      lease: randomUUID(),
      leaseExpiresAt: Date.now() + 10 * 60_000,
    })!
    const job: Active = {
      assignment: claimed,
      origins: new Set(origins),
      controller: task.controller,
    }
    this.host.active.set(claimed.id, job)
    return { claimed, job }
  }

  protected abstract runStandalonePhase0(run: Run, task: CoordinatorTask): Promise<void>
}
