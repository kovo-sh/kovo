/** Why a lead went to no reviewer, in plain words. */
import type { SkipReason } from '../../../../src/actions/run-timeline.ts'

/** A new skip reason does not compile until it has its sentence here. */
const SKIP_SENTENCES: Record<SkipReason, string> = {
  unwitnessed_source_only: 'No effect seen on the live app',
  state_pollution: 'The run itself changed the access or data being tested',
  intervening_state_pollution: 'The run itself changed the access or data being tested',
  already_acquitted: 'Cleared earlier on the same evidence',
  already_judged: 'Reported earlier on the same evidence',
  highest_ranked_actor_only: 'Only the highest-ranked user could do this',
  probe_unrecorded: 'The test request was not recorded',
  probe_not_served: 'The test request never got a successful answer',
  anonymous_public_object: 'Anyone can read this without signing in',
  own_object_disclosed: 'The user only saw their own data',
  wire_read_lacks_counterparty_data: "The answer held nobody else's data",
  db_sensor_confirmed_noop: 'The database shows that nothing changed',
  snapshot_unresolved: 'The recorded evidence could not be read in full',
}

/** Null for a reason this page does not know: an older or a newer Kovo recorded it. */
export const skipSentence = (reason: string): string | null =>
  Object.hasOwn(SKIP_SENTENCES, reason) ? SKIP_SENTENCES[reason as SkipReason] : null
