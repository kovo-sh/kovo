/**
 * The closed revocation scope of a `temporal_revocation` round from its bound witness roles (pure, `layer: verify`): split
 * from `prove-causal-temporal-producer.ts` so an offline replay of a recorded pin reaches it without loading the prove host.
 */
import type { RevocationKind, TemporalRevocationCausalRequest } from '../../kernel/index.ts'
import { assertNever } from '../../../shared/run-status.ts'

type RevocationScope = TemporalRevocationCausalRequest['revocationScope']
/** The scope witness roles a round may bind beside its core arms. */
export type TemporalScopeRole =
  | 'loginRepeat'
  | 'freshLoginGranted'
  | 'freshLoginDenied'
  | 'preGrantControl'
  | 'grantEvent'

/** The round's closed scope, or the host refusal of a round whose bound witnesses the kind's scope cannot cite. */
export type TemporalScopeArming =
  | { readonly kind: 'scoped'; readonly scope: RevocationScope }
  | { readonly kind: 'refused'; readonly code: string; readonly hint: string }

/**
 * 2B-Pre-4k2: the round's closed revocation scope from its bound witness roles. A `logout` / `token_revoke` cites its
 * optional `loginRepeat` sibling grant; `password_reset` / `account_disable` need the fresh-login pair and
 * `grant_revoke` / `share_revoke` the grant witnesses (missing: refused). A fresh-login pair bound beside a kind that
 * never locks the account's login is a mislabelled arm, refused rather than silently dropped (GEN10-W2 parity).
 */
export function temporalRevocationScopeOf(
  kind: RevocationKind,
  id: (role: TemporalScopeRole) => string | undefined,
): TemporalScopeArming {
  const refused = (code: string, hint: string) => ({ kind: 'refused', code, hint }) as const
  const fresh = [id('freshLoginGranted'), id('freshLoginDenied')] as const
  switch (kind) {
    case 'logout':
    case 'token_revoke':
    case 'grant_revoke':
    case 'share_revoke':
      if (fresh.some(r => r !== undefined))
        return refused(
          'fresh_login_control_not_applicable',
          `a ${kind} never locks the account's login: bind freshLoginGranted / freshLoginDenied only on ` +
            'password_reset / account_disable.',
        )
      break
    case 'password_reset':
    case 'account_disable':
      break
    default:
      return assertNever(kind)
  }
  switch (kind) {
    case 'logout':
    case 'token_revoke':
      return {
        kind: 'scoped',
        scope: {
          kind: 'credential_revoke',
          revocation: kind,
          loginRepeat: id('loginRepeat') ?? null,
        },
      }
    case 'password_reset':
    case 'account_disable': {
      const [freshLoginGranted, freshLoginRejection] = fresh
      if (freshLoginGranted === undefined || freshLoginRejection === undefined)
        return refused(
          'fresh_login_denied_missing',
          `a ${kind} needs the identical login granted before the baseline and denied after the revocation: ` +
            "kovo.control('freshLoginGranted', fn), then kovo.control('freshLoginDenied', fn).",
        )
      const scope = {
        kind: 'credential_revoke',
        revocation: kind,
        freshLoginGranted,
        freshLoginRejection,
      } as const
      return { kind: 'scoped', scope }
    }
    case 'grant_revoke':
    case 'share_revoke': {
      const [preGrantControl, grantEvent] = [id('preGrantControl'), id('grantEvent')]
      if (preGrantControl === undefined || grantEvent === undefined)
        return refused(
          'grant_witness_missing',
          `a ${kind} needs the baseline request refused before the grant and the revoker's grant ` +
            '(roles preGrantControl and grantEvent; no kovo.control slot fills either).',
        )
      return {
        kind: 'scoped',
        scope: { kind: 'grant_or_share_revoke', revocation: kind, preGrantControl, grantEvent },
      }
    }
    default:
      return assertNever(kind)
  }
}
