/**
 * Shared prove-recipe copy (`layer: verify`, import-free): the stored `compute_expr` choreography and the PRG owner
 * two-read seed recipe. `ORACLE_SPEC_REGISTRY` cards advertise exactly the text settlement rejections quote, so the
 * card a worker reads before proving and the hint it gets after a rejection never contradict each other.
 */

/** Stored `compute_expr` settlement order (the registry `compute_expr_stored` row teaches exactly this). */
export const STORED_CHOREOGRAPHY_HINT =
  'mode "stored": render the eval route once (role "afterRead") as the baseline, store m.benign then render it ' +
  '(role "afterRead"), then store m.expr then render it (role "afterRead"); the render request never carries the expr. ' +
  'Store requests need no role and may answer PRG 302 / 303 when their own render is 2xx; ' +
  'kovo.storedCompute({ store, read }) drives the whole order.'

/** Challenge B was a host replay whose render URL named no remappable created-object id, so it re-read A's object. */
export const STORED_SECOND_CHALLENGE_HINT =
  'The host replayed your one stored challenge as challenge B, but no created-object id (JSON id leaf or Location) ' +
  "differed between the two stores on the render URL, so B's render re-read A's object: mint a second " +
  'kovo.mint(\'mathChallenge\') and store + render it yourself (role "afterRead"), or use kovo.storedCompute.'

/** The registry `compute_expr_stored` mode row (same shape as the registry's other mode rows). */
export const STORED_COMPUTE_EXPR_MODE = {
  spec: 'compute_expr_stored stored | mathChallenge | afterRead',
  ex: `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
await kovo.get(a.id, '/fixture-b/profile', { role: 'afterRead' })
await kovo.post(a.id, '/fixture-b/profile', { json: { bio: m.benign } })
await kovo.get(a.id, '/fixture-b/profile', { role: 'afterRead' })
await kovo.post(a.id, '/fixture-b/profile', { json: { bio: m.expr } })
await kovo.get(a.id, '/fixture-b/profile', { role: 'afterRead' })`,
  syntax: { kind: 'delimiters', openDelim: '{{', closeDelim: '}}' },
} as const

/** The PRG owner seed recipe (`redirectCreatedSetupOf` binds exactly this), front-loaded on the tenancy cards. */
export const PRG_SEED_RECIPE =
  'PRG setup (the owner create answers 302 / 303; prove mode never follows redirects): the seed binds only after ' +
  'TWO owner reads — GET the Location target, then one more 2xx owner read of the created object whose response ' +
  'echoes the victimCanary (the first read after a redirect never binds alone). ' +
  "kovo.adopt(r, '/location/path/<i>') names the created id for the probe; a bare numeric adopted id never settles " +
  'as the baseline on its own.'
