/** PRG form POST to a preview route that redirects to a rendered preview echoing the submitted body. */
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
  slug: 'prg-preview-reflection',
  pattern: 'PRG form-POST preview reflection',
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
    route: [SEG.preview],
    fields: [FIELD.csrf, FIELD.body],
    write: false,
    ownerOnly: false,
    twins: [DELTA.deny_404],
  },
  wire: {
    createStyle: CREATE.form_urlencoded,
    idEcho: ID_ECHO.location_header,
    idLocation: ID_LOCATION.canonical,
    denialShape: DENIAL.status_404,
  },
  pk: PK.int_seq,
  facet: 'browser_script_execution',
  recall: { kind: 'open_policy' },
}
