/**
 * KIS capsule-family hydrate (snapshot -> native kernel input) for the families whose capsule carries its kernel input
 * verbatim (`browser_exec`, `oob_custody`, `causal_authz`, `header_contract`), plus the oracle -> kernel-family map.
 * Split from `kernel-input-snapshot.ts` (which re-exports every symbol here).
 */
import type { BrowserExecInput } from '../../kernel/oracles/browser-exec.ts'
import type { OobCustodyInput } from '../../kernel/oracles/oob-custody.ts'
import type { HeaderContractInput } from '../../kernel/index.ts'
import { hydrateOobCustodyMacCustody } from './kis-oob-custody-capsule.ts'
import { remintedWitness, resealWireExchange } from './kis-extended-capsules.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import type {
  KisBrowserExecSnapshotV1,
  KisCausalSnapshotV3,
  KisHeaderContractSnapshotV1,
  KisOobCustodySnapshotV1,
  KisOracle,
} from './kernel-input-snapshot.ts'

export type KisKernelFamily =
  | 'flow_canary'
  | 'tenancy_canary'
  | 'access_control'
  | 'browser_exec'
  | 'header_contract'
/** Closed oracle-registry names (prove oracle / its vuln classes) of the capsule families that carry their kernel input. */
const CAPSULE_FAMILY_OF: Readonly<Record<string, 'browser_exec' | 'header_contract'>> = {
  browser_exec: 'browser_exec',
  xss_stored: 'browser_exec',
  xss_reflected: 'browser_exec',
  xss_dom: 'browser_exec',
  header_contract: 'header_contract',
  open_redirect: 'header_contract',
  cors_credentialed_read: 'header_contract',
}
export function kernelFamilyOf(oracle: KisOracle): KisKernelFamily | null {
  if (oracle === 'flow_canary') return 'flow_canary'
  if (oracle === 'tenancy_canary' || oracle === 'matrix_sweep') return 'tenancy_canary'
  if (oracle === 'access_control' || oracle === 'intra_tenant_rbac_bfla') return 'access_control'
  return Object.hasOwn(CAPSULE_FAMILY_OF, oracle) ? CAPSULE_FAMILY_OF[oracle]! : null
}

/** The captured `browser_exec` kernel input, verbatim (capture stored the exact dispatched input). */
export const hydrateBrowserExecInput = (s: KisBrowserExecSnapshotV1): BrowserExecInput =>
  s.browserExec

/** The captured `oob_custody` kernel input under the public replay key (signed tokens re-signed per binding). */
export const hydrateOobCustodyInput = (s: KisOobCustodySnapshotV1): OobCustodyInput =>
  hydrateOobCustodyMacCustody(s.oobCustody)

/** The captured `causal_authz` kernel request, verbatim (the kernel re-seals its ledger on every evaluation). */
export const hydrateCausalProofInput = (s: KisCausalSnapshotV3): KisCausalProofInput => s.causal

/** The captured `header_contract` kernel input with every host witness re-branded and every exchange re-sealed. */
export function hydrateHeaderContractInput(s: KisHeaderContractSnapshotV1): HeaderContractInput {
  const h = s.headerContract
  if (h.mode === 'open_redirect') {
    return {
      mode: h.mode,
      canaryOrigin: h.canaryOrigin,
      variantProbe: resealWireExchange(h.variantProbe),
      benignControl: resealWireExchange(h.benignControl),
      transcript: h.transcript.map(resealWireExchange),
      browserNavWitness: h.browserNavWitness
        ? { ...h.browserNavWitness, hostWitness: remintedWitness(h.browserNavWitness.hostWitness) }
        : null,
    }
  }
  const w = h.browserExecWitness
  return {
    mode: h.mode,
    canaryOrigin: h.canaryOrigin,
    victimRead: resealWireExchange(h.victimRead),
    anonControl: resealWireExchange(h.anonControl),
    browserExecWitness: w ? { ...w, hostWitness: remintedWitness(w.hostWitness) } : null,
  }
}
