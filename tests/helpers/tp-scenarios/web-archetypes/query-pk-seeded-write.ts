/** Primary key carried only in the query string (?id=N) of a write endpoint, seeded by the owner create. */
import {
  CODEC,
  CREATE,
  DEFECT,
  DELTA,
  DENIAL,
  FAMILY,
  FIELD,
  ID_ECHO,
  ID_LOCATION,
  PK,
  PRINCIPAL,
  SEG,
  TOPOLOGY,
} from '../../quirk-kit/neutral-tokens.ts'
import type { WebArchetype } from '../web-archetype.ts'

export const archetype: WebArchetype = {
  slug: 'query-pk-seeded-write',
  pattern: 'query-parameter primary-key seeded write',
  substrate: {
    family: FAMILY.tenancy_canary,
    roles: TOPOLOGY.two_tenant_peers,
    owner: PRINCIPAL.a_admin,
    actor: PRINCIPAL.b_admin,
    requiredRole: null,
    anonymousServed: false,
    plantedRow: false,
    defect: DEFECT.write,
    codec: CODEC.json_rest,
    route: [SEG.api, SEG.items],
    fields: [FIELD.id, FIELD.body],
    write: true,
    ownerOnly: true,
    twins: [DELTA.owner_predicate],
  },
  wire: {
    createStyle: CREATE.json,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.query,
    denialShape: DENIAL.status_403,
  },
  pk: PK.int_seq,
  facet: 'none',
  recall: { kind: 'open_policy' },
}
