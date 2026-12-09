/**
 * Gate-6 `retestProveScript` wiring for a confirmed `coding-prove` finding: load its stored `PersistedProveArtifact`
 * and bind the retest's prove host to the Gate-6 trial's own scoped broker + grant. The host mints fresh custody every
 * round and the untouched kernel settles it; this module only adapts transport and persona identity.
 *
 * Personas are projected with the seam principal projection's tenant / role rule (`classifyPersonaMetadata`), so a
 * changed tenant / role / auth binding surfaces as `role_binding_drift` (inconclusive), never a false `fixed`.
 */
import { createHash } from 'node:crypto'
import type { HttpMethod } from '../../domain.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import type { Store } from '../store.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import {
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from '../verify/coding-prove/prove-artifact.ts'
import type { CodingProvePersonaInfo } from '../verify/coding-prove/prove-host.ts'
import type { RetestProveScriptDeps } from '../verify/coding-prove/retest-prove-script.ts'

/** The finding's stored prove artifact (`null` for findings confirmed without one); a malformed row throws. */
export function loadGate6ProveArtifact(
  storage: Store | undefined,
  runId: string,
  findingId: string,
): PersistedProveArtifact | null {
  const row = storage?.findingsRepo.proveArtifact(runId, findingId) ?? null
  return row ? validatePersistedProveArtifact(JSON.parse(row.artifactJson)) : null
}

/**
 * Credentialed run personas as the confirming seam saw them: the grant personas with the seam principal projection's
 * tenant / role rule (`classifyPersonaMetadata`; tenant `tenantRef` else the classified tenant, role `privilege` else
 * `roleLabel` else elevated `owner` / `member`), anonymous aliases excluded.
 */
function grantProvePersonas(grant: Grant): CodingProvePersonaInfo[] {
  return [...(grant.personas?.values() ?? [])]
    .filter(p => canonicalPersonaId(p.handle) !== ANONYMOUS_PERSONA)
    .map(p => {
      const cls = classifyPersonaMetadata({
        handle: p.handle,
        roleLabel: p.roleLabel,
        privilege: p.privilege,
        tenantRef: p.tenantRef,
      })
      return {
        id: p.handle,
        tenant: p.tenantRef?.trim() || cls.tenants[0] || null,
        role: p.privilege || p.roleLabel?.trim() || (cls.elevated ? 'owner' : 'member'),
        authenticated: true,
      }
    })
    .sort((a, b) => a.id.localeCompare(b.id))
}

/**
 * The prove host's round-isolated jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`) as a broker session handle
 * (`/^[a-z0-9_-]{1,32}$/`): a deterministic digest, so one round reuses its jar and rounds never share one.
 */
const brokerSessionHandle = (session: string): string =>
  `p-${createHash('sha256').update(session, 'utf8').digest('hex').slice(0, 24)}`

/** Single-hop brokered send (never follows redirects) through the Gate-6 trial's scoped broker + grant. */
function brokerProveSend(
  broker: RequestBroker,
  grant: Grant,
  scope: { runId: string; assignmentId?: string },
): RetestProveScriptDeps['send'] {
  return async (
    persona: string,
    req: RuntimeHttpRequest,
    signal: AbortSignal,
  ): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    const anonymous = canonicalPersonaId(persona) === ANONYMOUS_PERSONA
    const res = await broker.executeHttp(
      {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        ...(req.headers ? { headers: { ...req.headers } } : {}),
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
        ...(anonymous ? {} : { persona }),
        ...(req.session ? { session: brokerSessionHandle(req.session) } : {}),
        runId: scope.runId,
        ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
        followRedirects: false,
      },
      grant,
      signal,
    )
    return { status: res.status, headers: { ...res.respHeaders }, body: res.body }
  }
}

/** Prove-host wiring for a Gate-6 `retestProveScript` round against the trial lab. */
export function gate6ProveRetestDeps(input: {
  runId: string
  assignmentId?: string
  broker: RequestBroker
  grant: Grant
  artifact: PersistedProveArtifact
  onCounter?: (name: string) => void
}): RetestProveScriptDeps {
  return {
    runId: input.runId,
    send: brokerProveSend(input.broker, input.grant, {
      runId: input.runId,
      ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
    }),
    personas: grantProvePersonas(input.grant),
    allowedOrigins: [input.artifact.targetOrigin],
    ...(input.onCounter ? { onCounter: input.onCounter } : {}),
  }
}
