/** MVC action segment before the id (/action/42) instead of the REST /42/action shape; the write lands on the action route. */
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
  slug: 'mvc-action-before-id',
  pattern: 'MVC action-before-ID non-REST route',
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
    route: [SEG.records, SEG.actions],
    fields: [FIELD.id, FIELD.body],
    write: true,
    ownerOnly: true,
    twins: [DELTA.tenant_scoped_query],
  },
  wire: {
    createStyle: CREATE.json,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_404,
  },
  pk: PK.int_seq,
  facet: 'none',
  recall: { kind: 'open_policy' },
}
