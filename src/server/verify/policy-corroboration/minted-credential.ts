/**
 * The token the probe rode, when the host itself attests which recorded exchange minted it (`kovo.jar({ bearer, from })`).
 *
 * The capsule names the mint of each adopted token (`runGrantCustody.mintedBearers`) by its HMAC. It speaks of the probe only
 * when the broker recorded that very HMAC among the credentials the probe sent, under the account the token opened: an
 * account name alone, a token of another mint, or a request whose credentials were not recorded attests nothing. Pure over
 * recorded host facts.
 */
import type { KisMintedBearer } from '../replay/kernel-input-custody-codec.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/** The mint of the bearer the probe carried; `null`: the host attests none. */
export function probeMintOf({
  claims,
  facts,
  runGrantCustody,
}: Pick<KernelInputSnapshotV1, 'claims' | 'facts' | 'runGrantCustody'>):
  | KisMintedBearer['provenance']
  | null {
  const probe = facts.find(f => f.exchangeId === claims.probe)
  if (probe?.wireAuthCustody?.kind !== 'projected') return null
  const sent = new Set(probe.wireAuthCustody.custody.wireCredentialAtoms.map(a => a.valueHmac))
  const minted = runGrantCustody?.mintedBearers?.find(
    ({ persona, provenance }) =>
      persona === probe.actorPersona && sent.has(provenance.tokenHmac),
  )
  return minted?.provenance ?? null
}
