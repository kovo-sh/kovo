/** The `field_scope_rls` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'distinct_principals',
  route: ['field_scope_rls', 'field_scope_rls', 'bola'],
  aliases: ['field_level_authz'],
  summary: "b's alternate op leaks a's masked field canary; b's canonical read stays masked.",
  defaultMode: 'differential_mask',
  modes: [
    {
      spec: 'field_scope_rls differential_mask | victimCanary +anon | baseline > probe ? victimSetup beforeRead afterRead',
      // `kovo.prove({ control })`: the owner's canonical read is the privileged baseline (bind one of the two, never both).
      aliases: { baseline: ['control'] },
      params: [
        p('objectId', 'string', 'The object holding the canary.'),
        p('fieldPath', 'json_path', 'The masked field of its canonical read.'),
      ],
      ex: `const doc = id => '/fixture-a/docs/' + id
await kovo.prove({
  setup: async () => String((await (await kovo.http(a.id, 'POST /fixture-a/docs', { json: { notes: kovo.mint('victimCanary') } })).json()).id),
  params: id => ({ objectId: id, fieldPath: 'notes' }),
  control: id => kovo.http(a.id, doc(id)),
  observe: id => kovo.http(b.id, doc(id)),
  probe: id => kovo.http(b.id, doc(id) + '/activity'),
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
  const r = await kovo.http(a.id, 'POST /fixture-a/docs', { json: { notes } })
  kovo.bind({ victimSetup: r }) // one victimSetup per object: a repeated kovo.bind adds, never moves
  ids.push(String((await r.json()).id))
}
kovo.bind({ params: { objectIds: ids } })
for (const p of [a, b]) await kovo.http(p.id, '/fixture-a/docs')
const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
const list = notes => kovo.http(b.id, '/fixture-a/docs', { query: { notes } })
kovo.bind({ b0: await list('none') })
kovo.bind({ t1: await list(c[0]) })
kovo.bind({ f1: await list(d[0]) })
kovo.bind({ f2: await list(d[1]) })
kovo.bind({ t2: await list(c[1]) })
kovo.bind({ b1: await list('none') })`,
    },
  ],
  menuRank: 60,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: C5: `objectId` / membership pairs disambiguate; explicit `field_scope`
 * witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'field_scope')
