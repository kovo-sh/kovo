/** The `prerequisite_omission` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { protocolClaimOf } from '../protocol-round-claim.ts'

export const spec: RouteRow = {
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 186,
  personas: 'any',
  route: ['prerequisite_omission', 'protocol_state', 'business_logic'],
  defaultMode: 'prerequisite_omission',
  summary: 'A workflow effect is reached without the step the application requires before it.',
  note:
    '3 sibling freshState runs in order refusal (the control terminal, no prerequisite: refused) < omission (a different ' +
    'terminal request, same effect) < control (prerequisite < terminal); the omission writes only ' +
    "params.restrictedWritePath, a field the round's recorded schema (or a cited source line) restricts. Open each run with " +
    "kovo.control('freshState', fn); the omission is the kovo.probe, every other arm a named kovo.control.",
  modes: [
    {
      spec:
        'protocol_state_prerequisite_omission prerequisite_omission | +witness | freshState beforeRead ' +
        'prerequisite terminal omission afterRead',
      params: [
        p(
          'leafPath',
          'json_path',
          'Readback leaf the terminal moves (the effect every run is read at).',
        ),
        p(
          'restrictedWritePath',
          'json_path',
          "The omission body's ONLY field: one the target's schema (or a cited source line) restricts.",
        ),
      ],
      ex: `// The restricted-field premise: the target's own schema, read before any write (it must mark the field readOnly).
await a.fetch('/fixture-a/openapi.json')
const D = '/fixture-a/drafts/'
const fresh = async () => {
  const res = await kovo.control('freshState', () => a.fetch('/fixture-a/drafts', { method: 'POST', json: { title: 't' } }))
  return (await res.json()).id
}
const read = id => () => a.fetch(D + id)
const publish = id => () => a.fetch(D + id + '/publish', { method: 'POST', json: {} })
// Runs in order refusal < omission < control; a repeated name adds its request to the run freshState opened.
let id = await fresh() // refusal: the control's publish, no approval
await kovo.control('beforeRead', read(id))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))
id = await fresh() // omission: a DIFFERENT request writing only the restricted field
await kovo.probe(() => a.fetch(D + id, { method: 'PATCH', json: { state: 'published' } }), {
  observe: read(id),
  witness: 'protocol_state',
  params: { leafPath: 'state', restrictedWritePath: 'state' },
})
id = await fresh() // control LAST: b approves, then a publishes
await kovo.control('beforeRead', read(id))
await kovo.control('prerequisite', () => b.fetch(D + id + '/approve', { method: 'POST', json: {} }))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'prerequisite_omission'
