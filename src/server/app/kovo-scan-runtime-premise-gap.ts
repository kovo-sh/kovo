/**
 * Hosted runtime binding of the shared white-box premise-gap bridge (`engine/coding-swarm/prove-premise-gap.ts`,
 * Harness Law 4 parity with the seam kernel port). The re-check is the ONE Mode-A `executeVerifyFinding` over the
 * runtime's own fact log, broker (never following redirects), live role-denial ledger and `repoDir`: a white-box run
 * auto-resolves the probe operation's source-declared role premise from the repo root; a black-box run (`repoDir:
 * null`) falls back to the same live-ledger resolution. Persona credentials never leave the broker: the vault view
 * carries ids, tenants and roles only.
 */
import type { ResolvedPersona } from '../boundary/custody/vault-types.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import {
  createPremiseGapBridge,
  type PremiseGapBridge,
} from '../engine/coding-swarm/prove-premise-gap.ts'
import type { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import { executeVerifyFinding } from '../engine/tools/verify-finding.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { ANON_PRINCIPAL } from '../verify/compiler/trace-witness-plan.ts'
import type { LiveChoreographTransport } from '../verify/inline/verify-auto-choreograph.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'
import { personaPrivileges, type PersonaPrivilege } from '../../domain.ts'

export interface RuntimePremiseGapDeps {
  readonly runId: string
  readonly factLog: HostFactLog
  /** White-box repo root (`null` => black-box: live-ledger premises only). */
  readonly repoDir: string | null
  readonly ledger: LiveRoleDenialLedger
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly {
    readonly id: string
    readonly tenant: string | null
    readonly role: string | null
  }[]
  /** Broker send that never follows redirects (a 3xx IS the control's outcome). */
  readonly sendNoRedirect: (
    persona: string,
    req: RuntimeHttpRequest,
  ) => Promise<RuntimeHttpResponse>
  /** Response header carrying the broker-recorded exchange id. */
  readonly exchangeIdHeader: string
  readonly bump: (name: string, delta?: number) => void
}

const PRIVILEGES: ReadonlySet<string> = new Set(personaPrivileges)

/** Secret-free vault view of the run personas (the broker owns every credential). */
function vaultPersonas(deps: RuntimePremiseGapDeps): ReadonlyMap<string, ResolvedPersona> {
  return new Map(
    deps.personas.map(p => {
      const role = p.role?.trim().toLowerCase() ?? null
      const persona: ResolvedPersona = {
        id: p.id,
        handle: p.id,
        roleLabel: p.role ?? p.id,
        tenantRef: p.tenant,
        privilege: role && PRIVILEGES.has(role) ? (role as PersonaPrivilege) : null,
        originAllowlist: [...deps.allowedOrigins],
        authKind: 'header',
        headerName: null,
        secret: '',
        canaryMarkers: [],
      }
      return [p.id, persona]
    }),
  )
}

function brokerTransport(deps: RuntimePremiseGapDeps): LiveChoreographTransport {
  return async req => {
    const principal = req.principalId?.trim()
    const persona = principal && principal !== ANON_PRINCIPAL ? principal : ANONYMOUS_PERSONA
    const res = await deps.sendNoRedirect(persona, {
      method: req.method,
      url: new URL(req.path, req.origin).href,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const exchangeId = res.headers[deps.exchangeIdHeader]
    if (!exchangeId)
      throw new Error(`premise_gap.recheck: broker response carried no ${deps.exchangeIdHeader}`)
    return { exchangeId, status: res.status, headers: res.headers, bodyText: res.body }
  }
}

/** The hosted runtime's premise-gap bridge: `observe` on `onRejected`, `settle` in `kernel.runProofScript`. */
export function createRuntimePremiseGapBridge(deps: RuntimePremiseGapDeps): PremiseGapBridge {
  const personas = vaultPersonas(deps)
  const transport = brokerTransport(deps)
  return createPremiseGapBridge({
    runId: deps.runId,
    bump: deps.bump,
    recheck: args =>
      executeVerifyFinding(args, {
        factLog: deps.factLog,
        runId: deps.runId,
        personas,
        transport,
        repoRoot: deps.repoDir,
        liveRoleDenialLedger: deps.ledger,
        count: (metric, n) => deps.bump(metric, n),
      }),
  })
}
