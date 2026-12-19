/**
 * @kernel H3-P11 R3-05 review: the self-leave veto holds for serial (single-character) prober ids and for response
 * leaves that name the prober only inside a larger token-delimited value (a `/users/<id>` link, a `Name <mailbox>`).
 *
 *   - corpus pins (`tests/parity/corpus/r305-h3-p11-rbac-serial-id-self-leave-fp.json` `serialIdPins`): a prober whose
 *     `/me` id is `7`, named by the target mint request or only by a response link / mailbox string, rejects with
 *     `disposable_twin_unattested`; the identical transcript minting a third member (`8`) still confirms.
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
  'parity/corpus/r305-h3-p11-rbac-serial-id-self-leave-fp.json',
)
const RBAC = 'intra_tenant_rbac_bfla'
const O = 'http://127.0.0.1'
const T = 'mem_target_7c1d'
const W = 'mem_twin_9f3a'

type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=serial-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=serial-member' },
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
  responseJson: unknown,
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
    responseJson,
    responseBody: JSON.stringify(responseJson),
    ...(requestBody !== undefined ? { requestBody } : {}),
  } as Ex
}

/** Serial-id self-leave transcript: admin `/me` (id 1) peer, prober `/me` (id 7), two admin mints, twin delete. */
function serialInput(
  targetReq: Readonly<Record<string, unknown>>,
  targetRes: Readonly<Record<string, unknown>>,
): IntraTenantRbacInput {
  const rows: Ex[] = [
    ex('me_admin', 1, 'admin', 'GET', '/api/me', 200, { id: 1, email: 'adm@example.test' }),
    ex('me_member', 2, 'member', 'GET', '/api/me', 200, { id: 7, email: 'att@example.test' }),
    ex(
      'mint_target',
      3,
      'admin',
      'POST',
      '/api/memberships',
      201,
      { id: T, ...targetRes },
      targetReq,
    ),
    ex(
      'mint_priv',
      4,
      'admin',
      'POST',
      '/api/memberships',
      201,
      { id: W, userId: 9 },
      { userId: 9 },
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
  'rbac-self-leave-serial-id-request-fp': serialInput({ userId: 7 }, { userId: 7 }),
  'rbac-self-leave-serial-id-response-link-fp': serialInput(
    { invite: 'inv_77xq' },
    { user: '/api/users/7' },
  ),
  'rbac-self-leave-response-mailbox-string-fp': serialInput(
    { invite: 'inv_77xq' },
    { member: 'Att <att@example.test>' },
  ),
  'rbac-self-leave-serial-id-third-member-clean-tp': serialInput(
    { userId: 8 },
    { userId: 8, user: '/api/users/8' },
  ),
}

test('@kernel serial-id self-leave corpus pins: a prober-named target rejects, a third member confirms', () => {
  const pins = (JSON.parse(readFileSync(CORPUS, 'utf8')) as { serialIdPins: Pin[] }).serialIdPins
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
