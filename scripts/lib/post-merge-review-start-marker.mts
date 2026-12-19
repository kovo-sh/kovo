/**
 * Start witness preload for an awaited scoped review child (post-merge-review-spawn.mts `startWitness`): loaded with
 * `node --import` ahead of the review script, it writes the marker file named by `KOVO_PMR_START_MARKER` the moment
 * node runs. A scoped child whose marker is missing at `close` never reached node (systemd-run refused its unit), so
 * its exit code is reviewer transport, never a review result. The variable is dropped so grandchildren never rewrite it.
 */
import { writeFileSync } from 'node:fs'

const MARKER_ENV = 'KOVO_PMR_START_MARKER'
const marker = process.env[MARKER_ENV]
if (!marker)
  throw new Error(`${MARKER_ENV} is not set: this preload runs only under spawnScopedReviewChild`)
writeFileSync(marker, `${process.pid}\n`, { mode: 0o600 })
delete process.env[MARKER_ENV]
