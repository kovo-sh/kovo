/**
 * When the DB write bracket leaves its third-tenant peer replay unsent (`layer: verify`; a send decision, never a verdict
 * input). A peer replay sent before a canary write may land that very canary, so the probe would change nothing; but the
 * kernel's DB row diff never confirms without the peer. The replay is therefore left out only when the round settles on
 * the HTTP canary plane whatever the DB shows, by the settlement's own owner binding rules. Any doubt keeps the peer.
 */
import type { DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import { plantedPersonasOf, type LocatedTarget } from './prove-db-bracket-scope.ts'
import { grantSeedOwnerMintAhead } from './prove-grant-seed-binding.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RoundState } from './prove-round-state.ts'
import { bindOwnerCanary } from './support/owner-canary-binding.ts'
import { ownerReadAnchorOf } from './support/prove-armer-helpers.ts'
import {
  carriesMutationCanary,
  type ProveCanaryMint,
} from './support/prove-exchange-custody-leaves.ts'
import { isWireOk } from './support/wire-reading.ts'

/** The bracketed row, and the round canaries located in the lab DB. */
interface ProbedRow {
  readonly target: DbRowTarget
  readonly located: readonly LocatedTarget[]
}

/**
 * Whether the HTTP canary plane, not the DB row diff, settles this probe. All of:
 *  - it carries the round's own mutation canary (a flag write or a delete confirms only on the DB row diff);
 *  - the settlement will bind an owner canary of another tenant (`ownerMintAhead`); an unbound round settles canary-less,
 *    where the DB row diff is the plane that confirms;
 *  - the owner's served baseline shows that canary, and it is the probed row's own.
 */
export function httpCanaryPlaneSettles(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  { target, located }: ProbedRow,
): boolean {
  if (!carriesMutationCanary(state.canaries, hop.usedHandles)) return false
  const anchor = ownerReadAnchorOf(state.exchanges, hop.persona)
  if (anchor.kind !== 'held' || !isWireOk(anchor.baseline)) return false
  const mint = ownerMintAhead(core, state, hop.persona)
  if (mint === undefined || mint.ownerTenant === personaInfoOf(core, hop.persona).tenant)
    return false
  const isProbedRow = (r: { readonly table: string; readonly pk: string }): boolean =>
    r.table === target.table && r.pk === target.pk
  const planted = plantedPersonasOf(core).flatMap(p => p.rows.filter(isProbedRow))
  const held = [...located.filter(l => isProbedRow(l.target)), ...planted].map(r => r.plaintext)
  return held.includes(mint.plaintext) && anchor.baseline.responseBody.includes(mint.plaintext)
}

/** The owner mint the settlement binds on the exchanges recorded so far: the round's own seed, else a grant seed. */
function ownerMintAhead(
  core: ProveHostCore,
  state: RoundState,
  prober: string,
): ProveCanaryMint | undefined {
  // Copies: binding stamps the mint, and only the settlement may do that.
  const own = bindOwnerCanary(
    state.canaries.map(c => ({ ...c })),
    state.exchanges,
  )
  if (own !== undefined) return own
  const { tenant, role } = personaInfoOf(core, prober)
  const seed = grantSeedOwnerMintAhead(
    core.personaMap.values(),
    {
      actorPersona: prober,
      actorTenant: tenant,
      actorRole: role,
      credentialFingerprint: credentialFingerprintOf(core, prober),
      seq: Number.POSITIVE_INFINITY,
    },
    state.exchanges,
    evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
  )
  return seed.kind === 'bound' ? seed.mint : undefined
}
