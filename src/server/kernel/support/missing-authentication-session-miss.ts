import { assertNever } from '../wire-body-dispatch.ts'

/**
 * Which conditions of anon-carrier rule 8 (`anonymousSessionMisses`, `missing-authentication-anon-carriers.ts`) a
 * `missing_authentication` probe's cookie session failed. Attribution only: the rule decides, this names what it found
 * missing, in fixed text that never carries a cookie, a token or a recorded value.
 */
export type AnonSessionMiss =
  | 'probe_session_unproven'
  | 'probe_set_cookie_unreadable'
  | 'no_prior_issuer'
  | 'issuer_window_not_quiet'
  | 'no_post_probe_replay'
  | 'post_probe_window_not_quiet'
  | 'replay_request_mismatch'
  | 'cookie_set_mismatch'
  | 'replay_not_bare'
  | 'replay_not_denied'
  | 'authed_twin_missing'

/** Details of `probe_not_anonymous`, never reject codes of their own, so the reject lattice does not list them. */
function missText(miss: AnonSessionMiss): string {
  switch (miss) {
    case 'probe_session_unproven':
      return 'the cookies the probe sent are unreadable, repeated, or not proven to come from a signed-out page'
    case 'probe_set_cookie_unreadable':
      return 'the probe response deletes a cookie, or sets one the host cannot read'
    case 'no_prior_issuer':
      return 'no signed-out GET of the probe path, sent before the probe, was served 2xx to start the session'
    case 'issuer_window_not_quiet':
      return 'between that signed-out GET and the probe, another request may have changed state'
    case 'no_post_probe_replay':
      return 'no later bare replay of the sibling guard request sends the cookies the probe ended with'
    case 'post_probe_window_not_quiet':
      return 'between the probe and the first later use of its cookies, another request may have changed state'
    case 'replay_request_mismatch':
      return 'the first later use of the probe cookies is not the sibling guard request (same method, path and body)'
    case 'cookie_set_mismatch':
      return 'the guard replay does not send exactly the cookies the probe sent, updated by those its response set'
    case 'replay_not_bare':
      return 'the guard replay carries an actor, a credential or a non-transport header'
    case 'replay_not_denied':
      return 'the guard replay was not refused as unauthenticated'
    case 'authed_twin_missing':
      return (
        'no signed-in replay of the guard request, authenticated by its cookies alone and sending every cookie name of ' +
        'the signed-out replay, was served'
      )
    default:
      return assertNever(miss)
  }
}

/** The failed conditions, each as `code (what is missing)`. */
export const describeSessionMisses = (misses: readonly AnonSessionMiss[]): string =>
  misses.map(m => `${m} (${missText(m)})`).join('; ')
