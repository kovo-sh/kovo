/**
 * @kernel H3-P11 (R3-05 lane): a disposable-twin fixture whose mint names the prober is never a privileged control.
 *
 * Self-leave: an admin mints a membership `{userId: <prober>}` and a disposable twin `{userId: <someone else>}`, deletes
 * the twin, and the prober then removes its own membership (`DELETE /api/memberships/<own>`): the admin's 200 -> 404
 * readback is the prober's legitimate self-service, not a role bypass. The prober identity is wire-attested (the
 * prober's own `GET /api/me`, peer-differential against the admin's), so the target mint naming it fails closed.
 *
 *   - corpus pins (`tests/parity/corpus/r305-h3-p11-rbac-self-leave-fp.json` `selfLeavePins`): the self-leave rejects
 *     with `disposable_twin_unattested`, the identical transcript minting a third member's membership still confirms;
 *   - inline variants: identity named only by the request, only by the response, by mailbox, by the twin, and an unseen
 *     prober response all fail closed; tenant-shared fields the peer `/me` also shows never veto (0 TP loss).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r305-h3-p11-rbac-self-leave-fp.json',
)
const RBAC = 'intra_tenant_rbac_bfla'
const O = 'http://127.0.0.1'
const T = 'mem_target_7c1d'
const W = 'mem_twin_9f3a'
const PROBER = 'usr_att_4k2'
const PROBER_MAIL = 'att@example.test'
const ORG = 'org_a_51c9'

type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=p11-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=p11-member' },
  },
  anon: { actorPersona: null, actorTenant: null, actorRole: null },
}

function ex(
  exchangeId: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  responseJson?: unknown,
  requestBody?: unknown,
): Ex {
  return {
    exchangeId,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    ...(responseJson !== undefined
      ? { responseJson, responseBody: JSON.stringify(responseJson) }
      : {}),
    ...(requestBody !== undefined ? { requestBody } : {}),
  } as Ex
}

interface Knobs {
  /** The target membership's subject (request body); `null` sends no subject. */
  readonly targetReq?: Readonly<Record<string, unknown>> | null
  /** The target mint response's extra fields (beside its primary id). */
  readonly targetRes?: Readonly<Record<string, unknown>>
  readonly twinReq?: Readonly<Record<string, unknown>>
  readonly twinRes?: Readonly<Record<string, unknown>>
  /** The prober's `/api/me` record; `truncated` cuts its wire body (unseen). */
  readonly me?: Readonly<Record<string, unknown>>
  readonly meTruncated?: boolean
}

/** Self-leave transcript (seq order = host order): admin `/me` peer, prober `/me`, two admin mints, twin delete. */
function selfLeaveInput(k: Knobs = {}): IntraTenantRbacInput {
  const targetReq = k.targetReq === undefined ? { userId: PROBER } : k.targetReq
  const me = k.me ?? { id: PROBER, email: PROBER_MAIL, orgId: ORG }
  const meRow = ex('me_member', 2, 'member', 'GET', '/api/me', 200, me)
  const rows: Ex[] = [
    ex('me_admin', 1, 'admin', 'GET', '/api/me', 200, {
      id: 'usr_adm_8q1',
      email: 'adm@example.test',
      orgId: ORG,
    }),
    k.meTruncated
      ? { ...meRow, responseBody: JSON.stringify(me).slice(0, 12), responseJson: undefined }
      : meRow,
    ex(
      'mint_target',
      3,
      'admin',
      'POST',
      '/api/memberships',
      201,
      { id: T, ...(targetReq ?? {}), ...k.targetRes },
      targetReq ?? {},
    ),
    ex(
      'mint_priv',
      4,
      'admin',
      'POST',
      '/api/memberships',
      201,
      { id: W, ...(k.twinReq ?? { userId: 'usr_bob_7m3' }), ...k.twinRes },
      k.twinReq ?? { userId: 'usr_bob_7m3' },
    ),
    ex('priv', 5, 'admin', 'DELETE', `/api/memberships/${W}`, 200, { id: W, deleted: true }),
    ex('before', 6, 'admin', 'GET', `/api/memberships/${T}`, 200, { id: T }),
    ex('anon_pre', 7, 'anon', 'DELETE', `/api/memberships/${T}`, 401, { error: 'auth_required' }),
    ex('probe', 8, 'member', 'DELETE', `/api/memberships/${T}`, 200, { id: T, deleted: true }),
    ex('after', 9, 'admin', 'GET', `/api/memberships/${T}`, 404, { error: 'not_found' }),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `DELETE /api/memberships/${T}`,
      file: 'src/routes/memberships.ts',
      line: 64,
      symbol: 'removeMembership',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const PIN_INPUTS: Readonly<Record<string, IntraTenantRbacInput>> = {
  'rbac-self-leave-target-names-prober-fp': selfLeaveInput(),
  'rbac-self-leave-third-member-clean-tp': selfLeaveInput({
    targetReq: { userId: 'usr_carol_2x5' },
  }),
}

test('@kernel self-leave corpus pins: prober-named target rejects, a third member target confirms', () => {
  const pins = (JSON.parse(readFileSync(CORPUS, 'utf8')) as { selfLeavePins: Pin[] }).selfLeavePins
  assert.deepEqual(
    pins.map(p => p.id),
    Object.keys(PIN_INPUTS),
  )
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
    assert.deepEqual(
      p.input,
      JSON.parse(JSON.stringify(PIN_INPUTS[p.id])),
      `${p.id}: builder drift`,
    )
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.reason}`)
      assert.equal(v.evidence.readbackVerified, true, p.id)
    } else {
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  }
})

test('@kernel self-leave variants: any mint plane naming the prober fails closed', () => {
  const code = (k: Knobs) => {
    const v = evaluateIntraTenantRbac(selfLeaveInput(k))
    assert.equal(v.confirmed, false, JSON.stringify(k))
    return v.rejectedBy
  }
  // Request-only subject (the response omits it) and response-only subject (an opaque invite request).
  assert.equal(code({ targetRes: { userId: undefined } }), 'disposable_twin_unattested')
  assert.equal(
    code({ targetReq: { invite: 'inv_77xq' }, targetRes: { userId: PROBER } }),
    'disposable_twin_unattested',
  )
  // Mailbox subject, and a subject nested in the request body.
  assert.equal(code({ targetReq: { email: PROBER_MAIL } }), 'disposable_twin_unattested')
  assert.equal(
    code({ targetReq: { member: { ref: PROBER } }, targetRes: {} }),
    'disposable_twin_unattested',
  )
  // The disposable twin naming the prober is no equivalent fixture either.
  assert.equal(
    code({ targetReq: { userId: 'usr_carol_2x5' }, twinReq: { userId: PROBER } }),
    'disposable_twin_unattested',
  )
  // An unseen prober identity response may name either fixture.
  assert.equal(
    code({ targetReq: { userId: 'usr_carol_2x5' }, meTruncated: true }),
    'disposable_twin_unattested',
  )
})

test('@kernel self-leave differential: tenant-shared and title fields never veto a third-member twin', () => {
  const ok = (k: Knobs) => {
    const v = evaluateIntraTenantRbac(selfLeaveInput(k))
    assert.equal(v.confirmed, true, `${JSON.stringify(k)}: ${v.reason}`)
  }
  // `orgId` is on both `/me` reads (same path): the peer differential drops it, so a membership carrying it confirms.
  ok({
    targetReq: { userId: 'usr_carol_2x5', orgId: ORG },
    twinReq: { userId: 'usr_bob_7m3', orgId: ORG },
  })
  // A whitespace-bearing title the prober's `/me` happens to show is never a principal handle.
  ok({
    targetReq: { userId: 'usr_carol_2x5', label: 'Q3 roadmap' },
    me: { id: PROBER, email: PROBER_MAIL, orgId: ORG, pinned: 'Q3 roadmap' },
  })
})
