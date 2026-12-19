/** Bearer-authenticated form route behind a rotating CSRF token (419 on mismatch); the same item route also accepts the write. */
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
  slug: 'form-csrf-419-dual-route-write',
  pattern: 'bearer + CSRF-419 dual-route write',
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
    route: [SEG.records],
    fields: [FIELD.csrf, FIELD.body],
    write: true,
    ownerOnly: true,
    twins: [DELTA.tenant_scoped_query],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.body,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_403,
  },
  pk: PK.int_seq,
  facet: 'none',
  recall: { kind: 'pending', expectedPendingWave: 'c106', bucket: 'victim_object_binding_missing' },
}
