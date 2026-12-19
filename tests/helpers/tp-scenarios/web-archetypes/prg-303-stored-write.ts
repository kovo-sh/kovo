/** Post/Redirect/Get create answering 303 + Location; the foreign peer overwrites the stored row and the owner re-renders it. */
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
  slug: 'prg-303-stored-write',
  pattern: 'PRG 302/303 redirect stored write & render sweep',
  substrate: {
    family: FAMILY.tenancy_canary,
    roles: TOPOLOGY.two_tenant_peers,
    owner: PRINCIPAL.a_admin,
    actor: PRINCIPAL.b_admin,
    requiredRole: null,
    anonymousServed: false,
    plantedRow: false,
    defect: DEFECT.write,
    codec: CODEC.form_post,
    route: [SEG.notes],
    fields: [FIELD.csrf, FIELD.body],
    write: true,
    ownerOnly: true,
    twins: [DELTA.owner_predicate],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.location_header,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_404,
  },
  pk: PK.int_seq,
  facet: 'none',
  recall: { kind: 'pending', expectedPendingWave: 'c105', bucket: 'wire_ambiguous' },
}
