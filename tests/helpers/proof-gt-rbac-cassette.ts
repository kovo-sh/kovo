/**
 * Shared Proof-GT cassette fixture: one sanitized wire RBAC capsule (`proof_gt_cassette_v1`) that confirms under the live
 * kernel when the superior's read is served under `OWNER_FP` and rejects under `MEMBER_FP` (the clean twin: the superior is
 * served another answer than the probe, so the probe's answer is not the restricted one).
 */
import type { IntraTenantRbacExchange } from '../../src/server/kernel/index.ts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureRecordedRoleRound, type RecordedRoleRound } from './recorded-role-round.ts'

const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6'
export const OWNER_FP = 'owner-credential-fingerprint-01'
export const MEMBER_FP = 'member-credential-fingerprint-02'
const REPORT = '/api/reports/rep_owner_99'
/** The same address with one unreserved octet escaped: the spelling the vulnerable check misses. */
const ESCAPED = '/api/%72eports/rep_owner_99'

const REPORT_BODY = { id: 'rep_owner_99', title: MARK }

type Who = 'owner' | 'member' | null
const read = (
  exchangeId: string,
  seq: number,
  who: Who,
  path: string,
  status: number,
  body: unknown,
): IntraTenantRbacExchange => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', path, status },
  sentOrder: seq * 10,
  doneOrder: seq * 10 + 5,
  actorPersona: who === null ? null : `org-a:${who}`,
  actorTenant: who === null ? null : 'org-a',
  actorRole: who,
  credentialFingerprint: who === null ? null : who === 'owner' ? OWNER_FP : MEMBER_FP,
  requestHeaders: who === null ? {} : { authorization: `Bearer synthetic-${who}-session` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
})

/** A member read refused in its canonical spelling and served in an escaped one, between two refusals. */
export function roleRound(superiorFp = OWNER_FP): RecordedRoleRound {
  const report = REPORT_BODY
  const restricted = superiorFp === OWNER_FP ? report : { ...report, title: 'restricted view' }
  return {
    exchanges: [
      read('superior', 1, 'owner', REPORT, 200, restricted),
      read('denied_before', 2, 'member', REPORT, 403, { error: 'forbidden' }),
      read('probe', 3, 'member', ESCAPED, 200, report),
      read('denied_after', 4, 'member', REPORT, 403, { error: 'forbidden' }),
      read('anon', 5, null, ESCAPED, 401, { error: 'unauthenticated' }),
    ],
    ...{ probeId: 'probe', proberIds: [], marker: MARK },
  }
}

/** The round as the live lane seals it; `prior` rides as the run's exchanges outside the round. */
export const roleCapsule = (
  superiorFp: string,
  opId: string,
  prior: readonly KisFact[] = [],
): KernelInputSnapshotV1 => captureRecordedRoleRound(roleRound(superiorFp), opId, prior)

/** The same round whose refusals carried another request header: the wire core judges it an open policy. */
export function openRoleCapsule(opId: string): KernelInputSnapshotV1 {
  const round = roleRound()
  const exchanges = round.exchanges.map(e =>
    e.exchangeId.startsWith('denied')
      ? { ...e, requestHeaders: { ...e.requestHeaders, 'x-view': 'summary' } }
      : e,
  )
  // The owner is served the probed spelling too: the two-role reading the Tier 2 review argues from.
  const owner = read('owner_same_spelling', 0, 'owner', ESCAPED, 200, REPORT_BODY)
  return captureRecordedRoleRound({ ...round, exchanges: [owner, ...exchanges] }, opId)
}

/** One cassette record carrying a sanitized wire RBAC capsule; `OWNER_FP` confirms, `MEMBER_FP` rejects. */
export function cassette(
  caseId: string,
  isDecoy: boolean,
  superiorFp: string,
  extra: Record<string, unknown> = {},
) {
  const snapshot = sanitizeKernelInputSnapshot(roleCapsule(superiorFp, 'GET /api/reports/{id}'))
  return {
    schema: 'proof_gt_cassette_v1',
    caseId,
    app: 'app-alpha',
    findingId: 'finding-1',
    isDecoy,
    vulnClass: 'bfla',
    oracleId: 'intra_tenant_rbac_bfla',
    ...extra,
    snapshot,
  }
}
