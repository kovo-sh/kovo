/** The `authority_twin_mass_assign` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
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
  menuRank: 184,
  personas: 'any',
  route: ['authority_twin_mass_assign', 'protocol_state', 'mass_assignment'],
  defaultMode: 'authority_twin_mass_assign',
  summary:
    'A write accepts a privileged field its caller may not set (mass assignment, prototype pollution).',
  note:
    'Arms are the role tags of the mode spec. Optional params.vulnClass = mass_assignment | prototype_pollution (omitted: a ' +
    '__proto__ / constructor / prototype segment in restrictedWritePath means prototype_pollution); the write paths name ' +
    'scalar leaves (/roles/0, not /roles). A mass_assignment proof also needs a premise that the field is restricted, which ' +
    'no arm supplies: either the round GETs the OpenAPI / Swagger document that restricts the field, before the run writes ' +
    'anything, or params restrictionAnchor + restriction cite the source line that does.',
  modes: [
    {
      spec: 'protocol_state_authority_twin_mass_assign authority_twin_mass_assign | mutationCanary | beforeRead > benignControl > twinRead > probe > afterRead ? capabilityDenied capabilityGranted',
      params: [
        p('restrictedWritePath', 'json_path', 'Privileged field the probe writes.'),
        p('restrictedReadPath', 'json_path', 'Where the readbacks expose that field.'),
        p('benignFieldPath', 'json_path', 'Benign field the benign control writes.'),
        p(
          'benignReadPath',
          'json_path',
          'Where the readbacks expose that benign field (decoded payload; differs from a wrapped write body).',
        ),
        p(
          'restrictionAnchor',
          'string',
          "mass_assignment without a restricting OpenAPI document: 'relPath:line' of the source line that names the " +
            'restricted field and restricts its write.',
        ),
        p('restriction', 'string', 'With restrictionAnchor: the restriction that line declares.'),
      ],
      ex: `const read = () => a.fetch('/fixture-a/me')
const write = json => a.fetch('/fixture-a/me', { method: 'PATCH', json })
await kovo.control('beforeRead', read)
await kovo.control('benignControl', () => write({ bio: kovo.mint('mutationCanary') }))
await kovo.control('twinRead', read)
await kovo.probe(() => write({ tier: 'owner' }), { after: read })`,
    },
  ],
}

export const canSettle: RouteCanSettle = f => protocolClaimOf(f) === 'authority_twin_mass_assign'
