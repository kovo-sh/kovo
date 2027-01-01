/** The `field_scope_rls` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import { minted, witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'distinct_principals',
  route: ['field_scope_rls', 'field_scope_rls', 'bola'],
  aliases: ['field_level_authz'],
  summary: "b's alternate op leaks a's masked field canary; b's canonical read stays masked.",
  defaultMode: 'differential_mask',
  modes: [
    {
      spec: 'field_scope_rls differential_mask | victimCanary +anon | baseline > probe ? victimSetup beforeRead afterRead',
      // `kovo.control(fn)`: the owner's canonical read is the privileged baseline (bind one of the two, never both).
      aliases: { baseline: ['control'] },
      params: [
        p('objectId', 'string', 'The object holding the canary.'),
        p('fieldPath', 'json_path', 'The masked field of its canonical read.'),
      ],
      ex: `const doc = id => '/fixture-a/docs/' + id
await kovo.setup(async () => {
  const made = await a.fetch('/fixture-a/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } })
  return String((await made.json()).id)
})
await kovo.control(id => a.fetch(doc(id)))
await kovo.probe(id => b.fetch(doc(id) + '/activity'), {
  observe: id => b.fetch(doc(id)),
  params: id => ({ objectId: id, fieldPath: 'notes' }),
  witness: 'field_scope',
})`,
    },
    {
      // Membership: b never reads the masked field, yet a request value narrows b's response by it. Two owner
      // canaries, their host permutation decoys, ABBA nesting b0 > t1(c1) > f1(d1) > f2(d2) > t2(c2) > b1.
      spec: 'field_scope_rls_membership membership | victimCanary +anon | b0 > t1 > f1 > f2 > t2 > b1 ? victimSetup',
      params: [
        p(
          'objectIds',
          'json',
          "[id1, id2]: the objects holding c1 / c2 (b's masked reads name them).",
        ),
      ],
      ex: `const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
const ids = []
for (const notes of c) {
  // One victimSetup per object: a repeated named control adds, never moves.
  const r = await kovo.control('victimSetup', () => a.fetch('/fixture-a/docs', { method: 'POST', json: { notes } }))
  ids.push(String((await r.json()).id))
}
for (const user of [a, b]) await user.fetch('/fixture-a/docs')
const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
const list = notes => b.fetch('/fixture-a/docs', { query: { notes } })
await kovo.control('b0', () => list('none'))
await kovo.control('t1', () => list(c[0]))
await kovo.control('f1', () => list(d[0]))
await kovo.control('f2', () => list(d[1]))
await kovo.control('t2', () => list(c[1]))
await kovo.control('b1', () => list('none'))
await kovo.probe(() => list('none'), { params: { objectIds: ids } })`,
    },
  ],
  menuRank: 60,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: a host permutation decoy is the membership claim by itself; the masked-field
 * read (C5: `objectId` / `fieldPath` are ambiguous alone) needs its explicit `field_scope` witness.
 */
export const canSettle: RouteCanSettle = f =>
  witnessedOnly(f, 'field_scope') || minted(f, 'membershipDecoy')

/** A host permutation decoy is what only the membership oracle reads. */
export const admitModes: RouteAdmitModes = f => [
  { mode: minted(f, 'membershipDecoy') ? 'membership' : null, phase: 'read_only_prep' },
]
