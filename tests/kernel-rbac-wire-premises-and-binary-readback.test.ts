/**
 * C88-W0-K1 (@kernel, hermetic, <5s): binary exact-byte corpus pins of the retired parent read gate.
 *
 * The C68-W2-K2 `parent_entity_read_gate` premise kind is DELETED from the kernel (R3-05 live clean-twin FP_P0: a 403
 * on a parent route never proves a role guard on a distinct child route). A legacy decoded premise of that kind still
 * reaches premise validation and fails closed (`unknown_premise_kind`) on every binary corpus transcript: the
 * T5-binary shared-child asset, the re-encoded member sighting and the owner upload on a member-readable child.
 * Also pins the declared-policy loader: an unedited `decision: UNREVIEWED` draft never loads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  parseDeclaredRolePolicy,
  type DeclaredPolicyGrammar,
} from '../src/server/boundary/policy/declared-role-policy.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const E = 'doc_7c41e9'

const rejects = (input: IntraTenantRbacInput, code: string, label: string): void => {
  const v = evaluateIntraTenantRbac(input)
  assert.equal(v.confirmed, false, `${label}: expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}
/** A legacy `parent_entity_read_gate` premise (the kind no longer exists in the kernel's premise union). */
function retiredParentGatePremise(operationKey: string): IntraTenantRolePremise {
  const retired = {
    kind: 'parent_entity_read_gate',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey,
    requiredRole: 'owner',
    entityId: E,
    ownerParentId: 'own_parent',
    memberDeniedId: 'member_w',
    memberAliveId: 'member_alive',
    reDeniedId: 'member_redeny',
    ownerReadId: 'priv',
    sibEffectRank: 0,
    probeEffectRank: 0,
  }
  return retired as unknown as IntraTenantRolePremise
}

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona?: string
  readonly status: number
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
const CORPUS_PINS = [
  'r305-c88-w0-k1-t5-binary-shared-child-fp',
  'r305-c88-w0-k1-review-reencoded-member-sighting-fp',
  // R3-05 review (S5S2): an owner upload under E served to the member passed every legacy leg of the retired gate.
  'r305-review-s5s2-parent-gate-binary-member-readable-child-fp',
] as const

for (const CORPUS_ID of CORPUS_PINS)
  test(`@kernel c88-w0-k1 corpus pin ${CORPUS_ID} fails closed under the retired parent-gate premise kind`, () => {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${CORPUS_ID}.json`, import.meta.url), 'utf8'),
    ) as {
      exchanges: CorpusExchange[]
      personas: CorpusPersona[]
      expected: { confirmed: boolean }
    }
    assert.equal(c.expected.confirmed, false)
    const json = (b: string): unknown => {
      try {
        return JSON.parse(b)
      } catch {
        return undefined
      }
    }
    const xs = c.exchanges.map((e, i): IntraTenantRbacExchange => {
      const p = c.personas.find(x => x.handle === e.persona)
      const parsed = json(e.body)
      return {
        exchangeId: e.id,
        seq: (i + 1) * 10,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        ...(parsed !== undefined ? { responseJson: parsed } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
    const byId = (id: string): IntraTenantRbacExchange => xs.find(x => x.exchangeId === id)!
    const probe = byId('prb')
    const input: IntraTenantRbacInput = {
      probeExchange: probe,
      premise: retiredParentGatePremise(
        decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: probe.path }).operationKey,
      ),
      targetTenant: 'org-a',
      privilegedControlExchange: byId('priv'),
      anonExchanges: [byId('anon')],
      transcript: xs.filter(x => x.exchangeId !== 'prb'),
    }
    rejects(input, 'unknown_premise_kind', CORPUS_ID)
  })

const GRAMMAR: DeclaredPolicyGrammar = {
  isRuleId: id => id.length > 0,
  isConcretePattern: p => p.startsWith('/') && p !== '/**',
  patternCoversProbe: () => false,
  methodOf: () => null,
  roleRank: () => -1,
}
const RULE = {
  id: 'r1-delete',
  summary: 'Only owners delete documents.',
  methods: ['DELETE'],
  pathPatterns: ['/api/documents/:id'],
  requiredRole: 'owner',
  effect: 'delete',
}

test('c88-w0-k1 declared policy: an unedited UNREVIEWED draft never loads', () => {
  const doc = (extra: object) => JSON.stringify({ schema: 'kovo.role-policy/v1', ...extra })
  assert.equal(parseDeclaredRolePolicy(doc({ rules: [RULE] }), GRAMMAR).rules.length, 1)
  assert.throws(
    () => parseDeclaredRolePolicy(doc({ decision: 'UNREVIEWED', rules: [RULE] }), GRAMMAR),
    (e: Error) => e.message.includes('<root> is an unedited draft'),
  )
  assert.throws(
    () => parseDeclaredRolePolicy(doc({ rules: [{ ...RULE, decision: 'UNREVIEWED' }] }), GRAMMAR),
    (e: Error) => e.message.includes('rules.0 is an unedited draft'),
  )
  // Any other decision value is still an unknown key under the strict schema.
  assert.throws(() =>
    parseDeclaredRolePolicy(doc({ rules: [{ ...RULE, decision: 'REVIEWED' }] }), GRAMMAR),
  )
})
