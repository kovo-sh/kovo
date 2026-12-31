/** Slack alert limits: Slack's own Block Kit field sizes, one delivery attempt's wall clock, and the headline list. */

/** Slack rejects a `section` text longer than this. */
// kovo-cap: physical:SLACK_BLOCK_KIT (external API limit; text cut to fit ends in an ellipsis)
export const SLACK_SECTION_TEXT_MAX_CHARS = 3_000
/** Slack rejects a `header` text longer than this. */
// kovo-cap: physical:SLACK_BLOCK_KIT (external API limit; text cut to fit ends in an ellipsis)
export const SLACK_HEADER_TEXT_MAX_CHARS = 150
/** New findings named in one alert. The message says how many more there are and links to the run. */
// kovo-cap: physical:SLACK_BLOCK_KIT (all lines share one section)
export const SLACK_ALERT_TOP_FINDINGS = 5
/** Wall clock of one delivery attempt. */
export const SLACK_DELIVERY_TIMEOUT_MS = 10_000
