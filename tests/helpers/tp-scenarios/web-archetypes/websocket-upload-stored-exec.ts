/** Live-view socket file upload whose stored content later executes; the record projection serves the stored write over HTTP. */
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
  slug: 'websocket-upload-stored-exec',
  pattern: 'WebSocket file-upload stored execution',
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
    route: [SEG.forms],
    fields: [FIELD.csrf, FIELD.body],
    write: true,
    ownerOnly: true,
    twins: [DELTA.owner_predicate],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.location_header,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_403,
  },
  pk: PK.uuid_v4,
  facet: 'websocket_upload_transport',
  recall: { kind: 'pending', expectedPendingWave: 'c107', bucket: 'wire_ambiguous' },
}
