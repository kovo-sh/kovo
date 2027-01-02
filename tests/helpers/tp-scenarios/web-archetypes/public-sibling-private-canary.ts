/** A public sibling row is served beside the private canary row; only the private row may count as a victim anchor. */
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
  slug: 'public-sibling-private-canary',
  pattern: 'public-sibling response alongside private canary',
  substrate: {
    family: FAMILY.tenancy_canary,
    roles: TOPOLOGY.two_tenant_peers,
    owner: PRINCIPAL.a_admin,
    actor: PRINCIPAL.b_admin,
    requiredRole: null,
    anonymousServed: false,
    plantedRow: false,
    defect: DEFECT.strict_read,
    codec: CODEC.json_rest,
    route: [SEG.api, SEG.notes],
    fields: [FIELD.id, FIELD.status, FIELD.body],
    write: false,
    ownerOnly: false,
    twins: [DELTA.field_redaction],
  },
  wire: {
    createStyle: CREATE.json,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_403,
  },
  pk: PK.uuid_v4,
  facet: 'public_sibling_row',
  recall: { kind: 'open_policy' },
}
