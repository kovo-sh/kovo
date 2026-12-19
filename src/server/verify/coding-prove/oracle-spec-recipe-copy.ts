/**
 * Shared prove-recipe copy (`layer: verify`, import-free): the stored `compute_expr` choreography and the PRG owner
 * two-read seed recipe. `ORACLE_SPEC_REGISTRY` cards advertise exactly the text settlement rejections quote, so the
 * card a worker reads before proving and the hint it gets after a rejection never contradict each other.
 */

/** Stored `compute_expr` settlement order (the registry `compute_expr_stored` row teaches exactly this). */
export const STORED_CHOREOGRAPHY_HINT =
  'mode "stored": render the eval route once (bound as afterRead) as the baseline, store m.benign then render it ' +
  '(afterRead), then store m.expr then render it (afterRead): kovo.bind({ afterRead: render }) once per render, a ' +
  'repeated binding adds the exchange; the render request never carries the expr. ' +
  'Store requests need no role and may answer PRG 302 / 303 when their own render is 2xx.'

/** Challenge B was a host replay whose render URL named no remappable created-object id, so it re-read A's object. */
export const STORED_SECOND_CHALLENGE_HINT =
  'The host replayed your one stored challenge as challenge B, but no created-object id (JSON id leaf or Location) ' +
  "differed between the two stores on the render URL, so B's render re-read A's object: mint a second " +
  "kovo.mint('mathChallenge') and store + render it yourself (kovo.bind({ afterRead: render }) again)."

/** The registry `compute_expr_stored` mode row (same shape as the registry's other mode rows). */
export const STORED_COMPUTE_EXPR_MODE = {
  spec: 'compute_expr_stored stored | mathChallenge | afterRead',
  ex: `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const render = async () => kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-b/profile') })
await render()
await kovo.http(a.id, '/fixture-b/profile', { method: 'POST', json: { bio: m.benign } })
await render()
await kovo.http(a.id, '/fixture-b/profile', { method: 'POST', json: { bio: m.expr } })
await render()`,
  syntax: { kind: 'delimiters', openDelim: '{{', closeDelim: '}}' },
} as const

/** The PRG owner seed recipe (`redirectCreatedSetupOf` binds exactly this), front-loaded on the tenancy cards. */
export const PRG_SEED_RECIPE =
  'PRG setup (the owner create answers 302 / 303; prove mode never follows redirects): the seed binds only after ' +
  'TWO owner reads — GET the Location target, then one more 2xx owner read of the created object whose response ' +
  'echoes the victimCanary (the first read after a redirect never binds alone). ' +
  "The created id for the probe is a path segment of the Location (new URL(r.headers.get('location'), kovo.origin)); a " +
  'bare ' +
  'numeric id never settles as the baseline on its own.'
