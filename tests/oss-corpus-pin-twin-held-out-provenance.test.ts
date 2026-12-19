/**
 * OSS corpus cohort firewall, explicit pins: a vulnerable / clean-twin pair is ONE unit, so pinning the vulnerable
 * member held out stamps permanent `wasHeldOut` provenance on its clean twin, and neither the twin nor the member can
 * later be pinned into `train` / `clean_twin`, even after the member graduates to `graduated_eval`.
 */
import { it } from 'node:test'
import assert from 'node:assert/strict'

type Fn = (...args: any[]) => any
const corpus = (await import(
  new URL('../scripts/lib/oss-corpus-manifest.mjs', import.meta.url).href
)) as Record<string, Fn>
const SALT_ENV = { KOVO_RB_HELDOUT_SALT: 'ef'.repeat(24) }

it('a clean twin inherits held-out provenance when its member is pinned held out', () => {
  const repos: Record<string, Record<string, unknown>> = {}
  const m = { schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 0, repos }
  corpus.assignRepo(m, 'acme/app', { env: SALT_ENV })
  corpus.assignRepo(m, 'acme/app-clean', { cleanTwinOf: 'acme/app', env: {} })
  assert.equal(repos['acme/app-clean'].wasHeldOut, undefined)

  corpus.pinCohort(m, 'acme/app', 'held_out_cve')
  assert.equal(repos['acme/app-clean'].wasHeldOut, true)
  corpus.pinCohort(m, 'acme/app', 'graduated_eval')
  assert.throws(() => corpus.pinCohort(m, 'acme/app-clean', 'train'), /cohort firewall/)
  assert.throws(() => corpus.pinCohort(m, 'acme/app-clean', 'clean_twin'), /cohort firewall/)
  assert.equal(repos['acme/app-clean'].cohort, 'clean_twin')

  // A legacy twin with no stamp still inherits its sealed member's provenance at pin time.
  repos['acme/app-legacy-clean'] = { cohort: 'clean_twin', cleanTwinOf: 'acme/app' }
  assert.throws(() => corpus.pinCohort(m, 'acme/app-legacy-clean', 'train'), /cohort firewall/)
  assert.equal(corpus.pinCohort(m, 'acme/app-legacy-clean', 'graduated_eval').wasHeldOut, true)
})
