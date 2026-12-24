/**
 * pmr-194d47296ff5: the broker's sealed egress identity on a fixture hop recorded into a `HostFactLog`. A live fact the
 * broker projected no identity onto reads `fact_log_unbound` and never binds (`liveFactArmIdentityOf`), so every live
 * pairing fixture records one: a persona whose `sid` cookie is its vault credential, or (`null`) the credential-free
 * principal. Run-scoped HMACs are fixture digests (never a credential value).
 */
import { createHash } from 'node:crypto'
import type {
  HmacDomainId,
  HostArmIdentity,
  PersonaHandle,
} from '../../src/server/core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../../src/server/core/ports/kernel-host-ports.ts'

const DOMAIN = 'd'.repeat(64) as HmacDomainId

export function brokerArmIdentityOf(actor: string | null): HostArmIdentity {
  if (actor === null)
    return {
      kind: 'attested',
      domain: DOMAIN,
      principal: { kind: 'anonymous' },
      atoms: [],
      negotiation: [],
    }
  const sid = createHash('sha256').update(`sid=${actor}`).digest('hex') as WireBindingHmac
  const handle = actor as PersonaHandle
  return {
    kind: 'attested',
    domain: DOMAIN,
    principal: { kind: 'persona', handle, tenant: null, vaultAtomHmacs: [sid] },
    atoms: [
      {
        carrier: 'cookie',
        name: 'sid',
        valueHmac: sid,
        source: { kind: 'persona_vault', persona: handle },
      },
    ],
    negotiation: [],
  }
}
