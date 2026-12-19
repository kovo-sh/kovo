/**
 * `kovo.mint.membershipDecoy({ permutes: c })` (`layer: verify`): the host-chosen permutation decoy of one owner canary
 * this round already minted (`kovo.mint.canary({ kind: 'owner' })`), for the `field_scope_rls` `membership` mode.
 *
 * The script never supplies decoy text: the host derives the equal-length, same-multiset, never-equal decoy from the
 * canary plaintext with the kernel's own `membershipDecoy` (sealed index permutation `decoy[j] = canary[p[j]]`), puts it
 * on the round's mint ledger under an opaque handle (substituted on egress, scrubbed from views) and seals the
 * `{ permutes: canary }` lineage on a round-keyed WeakMap slot (dropped with the round) that the settlement reads.
 */
import {
  membershipDecoy,
  type MembershipPair,
} from '../../kernel/support/field-scope-membership.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** One sealed decoy mint: its opaque handle, the owner canary it permutes and the host permutation. */
export interface MembershipDecoyMint {
  readonly handle: string
  readonly canaryHandle: string
  readonly pair: Omit<MembershipPair, 'objectId'>
}

const MEMBERSHIP_DECOY_USAGE =
  "const c = kovo.mint.canary({ kind: 'owner' }); const d = kovo.mint.membershipDecoy({ permutes: c })"

/** The round's decoy mints in mint order (one per permuted canary); empty before the first. */
const DECOY_SLOTS = new WeakMap<RoundState, MembershipDecoyMint[]>()

export const roundMembershipDecoys = (state: RoundState): readonly MembershipDecoyMint[] =>
  DECOY_SLOTS.get(state) ?? []

/** Mint (or return the one already minted) host decoy of the owner canary handle `opts.permutes`. */
export function mintMembershipDecoy(
  state: RoundState,
  opts: Readonly<Record<string, unknown>> | undefined,
): string {
  const permutes = opts?.['permutes']
  const canary = state.canaries.find(c => c.handle === permutes)
  if (typeof permutes !== 'string' || canary?.kind !== 'victimCanary') {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint.membershipDecoy: permutes must be an owner canary this round minted',
      MEMBERSHIP_DECOY_USAGE,
    )
  }
  const ledger = DECOY_SLOTS.get(state) ?? []
  const held = ledger.find(d => d.canaryHandle === canary.handle)
  if (held) return held.handle
  const derived = membershipDecoy(canary.plaintext)
  if (!derived) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint.membershipDecoy: this canary admits no sound host permutation; mint a fresh owner canary',
      MEMBERSHIP_DECOY_USAGE,
    )
  }
  const handle = mintHandle(derived.decoy)
  state.mints.set(handle, { handle, kind: 'membershipDecoy', plaintext: derived.decoy })
  ledger.push({
    handle,
    canaryHandle: canary.handle,
    pair: { canary: canary.plaintext, ...derived },
  })
  DECOY_SLOTS.set(state, ledger)
  return handle
}
