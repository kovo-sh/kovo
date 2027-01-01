/** Whether the broker attests that a request carried no credential. Pure over the sealed custody, never a header's name. */
import type { HostWireAuthCustody } from '../../core/ports/kernel-host-ports.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isAnonymousKisFact } from './wire-request.ts'

export const custodyOf = ({ wireAuthCustody: wire }: KisFact): HostWireAuthCustody | null =>
  wire?.kind === 'projected' ? wire.custody : null

/** Sent under no account and with no credential but the cookies any visitor is handed. */
export function isCredentialFree(snapshot: KernelInputSnapshotV1, f: KisFact): boolean {
  const custody = custodyOf(f)
  if (custody === null || !isAnonymousKisFact(snapshot, f)) return false
  const guest = new Set<string>(custody.guestAtomHmacs ?? [])
  return custody.wireCredentialAtoms.every(a => guest.has(a.valueHmac))
}
