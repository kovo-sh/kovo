/** Compound tenant + parent container path (container id + child id); the probe keeps the child id and swaps the container prefix. */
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
  slug: 'compound-tenant-parent-path-swap',
  pattern: 'compound tenant + parent container path swap',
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
    route: [SEG.api, SEG.comments],
    fields: [FIELD.id, FIELD.parentId, FIELD.body],
    write: false,
    ownerOnly: false,
    twins: [DELTA.tenant_scoped_query],
  },
  wire: {
    createStyle: CREATE.json,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.nested_tenant,
    denialShape: DENIAL.status_404,
  },
  pk: PK.composite_tenant,
  facet: 'none',
  recall: { kind: 'open_policy' },
}
