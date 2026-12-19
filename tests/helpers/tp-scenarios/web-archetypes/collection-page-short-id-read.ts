/** HTML collection page rendering a planted row addressed by a short numeric id; the projection reads the owner-created row. */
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
  slug: 'collection-page-short-id-read',
  pattern: 'collection-page HTML planted-row read with short numeric ID',
  substrate: {
    family: FAMILY.tenancy_canary,
    roles: TOPOLOGY.two_tenant_peers,
    owner: PRINCIPAL.a_admin,
    actor: PRINCIPAL.b_admin,
    requiredRole: null,
    anonymousServed: false,
    plantedRow: false,
    defect: DEFECT.strict_read,
    codec: CODEC.form_post,
    route: [SEG.members],
    fields: [FIELD.csrf, FIELD.body],
    write: false,
    ownerOnly: false,
    twins: [DELTA.tenant_scoped_query],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.location_header,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_403,
  },
  pk: PK.int_seq,
  facet: 'host_planted_row',
  recall: {
    kind: 'pending',
    expectedPendingWave: 'c106',
    bucket: 'victim_anchor_public_or_shared',
  },
}
