/** Query-selector list filter (the HTML filter page's selector served on its JSON twin); the scoped twin answers 200 empty to the foreign tenant. */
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
  slug: 'html-filter-ok-empty-read',
  pattern: 'HTML filter selector (200 empty to third tenant)',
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
    route: [SEG.items],
    fields: [FIELD.id, FIELD.body],
    write: false,
    ownerOnly: false,
    twins: [DELTA.tenant_scoped_query],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.query,
    denialShape: DENIAL.ok_empty,
  },
  pk: PK.int_seq,
  facet: 'none',
  recall: { kind: 'open_policy' },
}
