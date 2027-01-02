/** tenancy_canary stage: principal_a-baseline attribution and same-principal peer binding (pure, moved verbatim). */
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
// C-BIND-2G: this stage selects nothing on its own; the sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
/** A tagged principal_a baseline must be the probing principal itself (never the owner or another persona / tenant). */
export const baselineNotProber = (
  b: TenancyCanaryExchange | undefined,
  probe: TenancyCanaryExchange,
) =>
  !!b &&
  (isAnonExchange(probe)
    ? !isAnonExchange(b)
    : isAnonExchange(b) ||
      normStr(b.actorTenant) !== normStr(probe.actorTenant) ||
      normStr(b.actorPersona) !== normStr(probe.actorPersona))
