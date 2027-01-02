/**
 * What a `sso_login_csrf` (3B) receipt cites for the attacker callback it judged (`layer: verify`): the persistence seam
 * refuses a receipt that names no host-recorded exchange, and Chromium's own hops are never recorded as one.
 */
import type { CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { assertNever } from '../../run-status.ts'
import { navigatedTargetOf } from './prove-cross-site-record-assembly.ts'
import type { SsoJudgedOutcome, SsoPageRef } from './prove-cross-site-sso.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { mayHaveLandedWrite } from './support/wire-reading.ts'

/** Who minted a callback URL: a recorded round exchange's `Location`, or an authenticated Chromium page. */
export type CallbackMinter =
  | { readonly kind: 'exchange'; readonly exchangeId: string }
  | { readonly kind: 'page'; readonly persona: string | null }

/** Of the candidates that minted one URL, the one a recorded exchange backs; else the first page that saw it. */
export const citableMinterOf = <C extends { readonly minter: CallbackMinter }>(
  minters: readonly C[],
): C | undefined => minters.find(c => c.minter.kind === 'exchange') ?? minters[0]

/**
 * The exchanges the receipt cites and the request its finding names. A page-minted callback cites the writes by
 * which that page's persona planted `canary` (what ties the account the victim landed in to the attacker), and names the
 * callback the victim's page requested, never the planting write. The victim's readback proves the canary landed, so a
 * form write answered by a redirect counts, and one answered by an auth denial or a login redirect does not. With no
 * such write it cites nothing, so the persistence seam still refuses it.
 */
export function callbackCitationOf(
  minter: CallbackMinter,
  exchanges: readonly RecordedProveExchange[],
  canary: string,
  victimPage: Pick<SsoPageRef, 'session'>,
  callback: CrossSiteWireExchange,
): Pick<SsoJudgedOutcome, 'exchangeIds' | 'deciding'> {
  switch (minter.kind) {
    case 'exchange':
      return {
        exchangeIds: [minter.exchangeId],
        deciding: { decidingExchangeId: minter.exchangeId },
      }
    case 'page':
      return {
        exchangeIds: exchanges
          .filter(
            ex =>
              ex.actorPersona === minter.persona &&
              mayHaveLandedWrite(ex) &&
              carriesCanaryBytes(ex.requestBody ?? '', canary),
          )
          .map(ex => ex.exchangeId),
        deciding: { navigatedTarget: navigatedTargetOf(victimPage, callback) },
      }
    default:
      return assertNever(minter, 'CallbackMinter')
  }
}
