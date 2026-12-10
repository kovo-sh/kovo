/**
 * Deterministic-engine shared primitives.
 *
 * The legacy in-product deterministic closed loop (`runDeterministicEngine`) and its floor-lane
 * planning/harvest/probe helpers were retired in Tier-B (PR-N3/PR-N4): the Recall v10 matrix sweep is
 * the sole `--no-llm` path. What remains are the small primitives still consumed by live callers:
 * run budget defaults (`execution.ts`), the conventional-wordlist flag, intent families
 * (`exec-dispatch.ts`), and operator-declared staging teardown (`run-actor.ts`).
 */
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { PersonaPrivilege } from '../../../domain.ts'

export const defaultEngineMaxRequests = 1800
export const defaultEngineMaxDurationMs = 240_000
/** Wall-clock safety margin over `maxDurationMs` for `--no-llm` runs (request-count driven). */
export const deterministicWallMarginMs = 120_000
/** Conventional wordlist routes default OFF unless `KOVO_CONVENTIONAL_WORDLIST=1|true|on|yes`. */
export const conventionalWordlistEnv = 'KOVO_CONVENTIONAL_WORDLIST'

export function conventionalWordlistEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env[conventionalWordlistEnv]
  if (raw === undefined) return false
  const value = raw.trim().toLowerCase()
  if (value === '') return false
  return value === '1' || value === 'true' || value === 'on' || value === 'yes'
}

export interface EnginePersona {
  handle: string
  roleLabel: string
  privilege: PersonaPrivilege | null
  tenant?: string
}

/**
 * An operator-declared run-scoped teardown hook from the run's staging/scope configuration. Teardown
 * is never inferred from discovered routes: a discovered `POST …/cleanup` endpoint is application
 * surface, and firing an unsolicited mutating request at it is exactly what staging isolation forbids.
 */
export interface StagingTeardownHook { origin: string; path: string }

/**
 * Resolve the declared teardown hooks into concrete targets. The run id is passed as a query
 * parameter so teardown can never address a broad sweep; hooks whose path is not an absolute,
 * query-free path are rejected (fail closed) rather than rewritten.
 */
function stagingTeardownTargets(
  hooks: readonly StagingTeardownHook[],
  runId: string,
): Array<{ origin: string; pathAndQuery: string }> {
  if (!runId) return []
  const targets: Array<{ origin: string; pathAndQuery: string }> = []
  const seen = new Set<string>()
  for (const hook of hooks) {
    if (!hook.origin || !hook.path.startsWith('/') || hook.path.includes('?') || hook.path.includes('#')) continue
    const pathAndQuery = `${hook.path}?runId=${encodeURIComponent(runId)}`
    const key = `${hook.origin} ${pathAndQuery}`
    if (seen.has(key)) continue
    seen.add(key)
    targets.push({ origin: hook.origin, pathAndQuery })
  }
  return targets
}

/**
 * Invoke the operator-declared run-scoped teardown hook with an explicit `cleanup` scope context
 * (allowed by the staging contract without weakening it), trying each declared origin until one
 * acknowledges the run id. Returns the number of tagged entities the target removed. With no declared
 * hook nothing is sent; a `staging.cleanup_skipped` event surfaces the tagged entities left behind.
 */
export async function cleanupStagedEntities(input: {
  teardownHooks: readonly StagingTeardownHook[]
  runId: string
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  assignmentId?: string
  log?: (kind: string, message: string, data?: Record<string, unknown>) => void
}): Promise<number> {
  const targets = stagingTeardownTargets(input.teardownHooks, input.runId)
  if (!targets.length) {
    input.log?.('staging.cleanup_skipped', 'No operator-declared teardown hook; tagged staging entities were left in place.', {
      declaredHooks: input.teardownHooks.length,
    })
    return 0
  }
  let lastStatus: number | null = null
  for (const target of targets) {
    try {
      const exchange = await input.broker.executeHttp({
        origin: target.origin,
        method: 'POST',
        pathAndQuery: target.pathAndQuery,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runId: input.runId }),
        scopeHook: 'cleanup',
        runId: input.runId,
        ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
        followRedirects: false,
        timeoutMs: 10_000,
      }, input.grant, input.signal)
      if (exchange.status < 200 || exchange.status >= 300) {
        lastStatus = exchange.status
        continue
      }
      let removed = 0
      try {
        const parsed = JSON.parse(exchange.body) as { removed?: unknown }
        if (typeof parsed.removed === 'number' && Number.isFinite(parsed.removed)) removed = Math.max(0, parsed.removed)
      } catch { /* non-JSON cleanup ack: nothing countable */ }
      input.log?.('staging.cleanup', `Run-scoped cleanup removed ${removed} tagged entit${removed === 1 ? 'y' : 'ies'}.`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
        removed,
      })
      return removed
    } catch (error) {
      input.log?.('staging.cleanup_error', `Run-scoped cleanup hook failed: ${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)}`, {
        hook: target.pathAndQuery.split('?')[0],
        origin: target.origin,
      })
    }
  }
  if (lastStatus !== null) {
    input.log?.('staging.cleanup_error', `Run-scoped cleanup hook returned HTTP ${lastStatus} on every candidate origin.`, {
      hook: targets[0].pathAndQuery.split('?')[0],
      status: lastStatus,
      origins: targets.length,
    })
  }
  return 0
}

// ---------------------------------------------------------------------------------------------
// Class-family helpers shared with the agentic scope guard
// ---------------------------------------------------------------------------------------------

export function intentFamily(intent: string): string {
  switch (intent) {
    case 'authz': case 'graphql': return 'authz'
    case 'sqli': return 'sqli'
    case 'xxe': return 'xxe'
    case 'ssrf': return 'ssrf'
    case 'traversal': return 'traversal'
    case 'redirect': return 'redirect'
    case 'xss': case 'stored_xss': return 'xss'
    case 'mass_assignment': return 'mass_assign'
    case 'csrf': return 'csrf'
    case 'cache': return 'cache'
    case 'secret_disclosure': return 'disclosure'
    case 'workflow': return 'logic'
    case 'race': return 'race'
    case 'ssti': return 'ssti'
    case 'command_injection': return 'cmdi'
    case 'webhook': return 'webhook'
    case 'auth_protocol': return 'auth'
    default: return intent
  }
}
