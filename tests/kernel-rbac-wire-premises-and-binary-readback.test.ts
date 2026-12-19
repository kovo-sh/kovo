/**
 * C88-W0-K1 (@kernel, hermetic, <5s): binary exact-byte readback under the `parent_entity_read_gate` premise.
 *
 * The premise is RETIRED (R3-05 live clean-twin FP_P0): a member denied the parent read of `E` but served the exact
 * sealed bytes of `E`'s binary child with owner upload lineage under `E` and no shared-child sighting passes every
 * legacy leg and still rejects (`parent_read_gate_unproven_child_guard`). The T5-binary shared-child asset (bytes uploaded outside `E`, read by the member
 * elsewhere, or served under another entity) rejects, as do member / late uploads, byte drift and the clean twin.
 * Also pins the declared-policy loader: an unedited `decision: UNREVIEWED` draft never loads.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-c88-w0-k1-t5-binary-shared-child-fp.json` (the replay harness
 * carries no premise for it, so this file evaluates it under the parent-gate premise and pins the reject code).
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
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const E = 'doc_7c41e9'
const PARENT = `/api/documents/${E}`
const FILE = `${PARENT}/file`
const PDF =
  '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  '% statement org-a quarterly ledger 95000\ntrailer << /Root 1 0 R >>\n%%EOF\n'
const PDF_HDR = { 'content-type': 'application/pdf' }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { cookie: 'sid=c88-member' },
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    requestHeaders: { cookie: 'sid=c88-owner' },
    ...o,
  })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })
const pdf = (o: ExIn): ExIn => ({ responseHeaders: PDF_HDR, responseBody: PDF, ...o })

interface Opts {
  readonly upload?: Partial<IntraTenantRbacExchange> | null
  readonly priv?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
}
/** Owner creates `E`, uploads the PDF under it; the member is denied `E` yet downloads its file. */
function gateInput(o: Opts = {}): IntraTenantRbacInput {
  const create = ownerEx({
    exchangeId: 'owner_create',
    seq: 2,
    method: 'POST',
    path: '/api/documents',
    requestBody: { title: 'q3' },
    status: 201,
    responseJson: { id: E, title: 'q3' },
  })
  const upload =
    o.upload === null
      ? []
      : [
          ownerEx({
            exchangeId: 'owner_upload',
            seq: 4,
            method: 'PUT',
            path: FILE,
            requestHeaders: { cookie: 'sid=c88-owner', 'content-type': 'application/pdf' },
            requestBody: PDF,
            status: 200,
            responseJson: { ok: true },
            ...o.upload,
          }),
        ]
  const ownParent = ownerEx({
    exchangeId: 'own_parent',
    seq: 10,
    method: 'GET',
    path: PARENT,
    status: 200,
    responseJson: { id: E, title: 'q3' },
  })
  const w = ex({
    exchangeId: 'member_w',
    seq: 20,
    method: 'GET',
    path: PARENT,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const alive = ex({
    exchangeId: 'member_alive',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member9', email: 'member@example.test' },
  })
  const priv = ownerEx(
    pdf({ exchangeId: 'priv', seq: 40, method: 'GET', path: FILE, status: 200, ...o.priv }),
  )
  const probe = ex(
    pdf({ exchangeId: 'probe', seq: 60, method: 'GET', path: FILE, status: 200, ...o.probe }),
  )
  const reDenied = ex({
    exchangeId: 'member_redeny',
    seq: 70,
    method: 'GET',
    path: PARENT,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'GET',
    path: probe.path,
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'parent_entity_read_gate',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: probe.path })
        .operationKey,
      requiredRole: 'owner',
      entityId: E,
      ownerParentId: 'own_parent',
      memberDeniedId: 'member_w',
      memberAliveId: 'member_alive',
      reDeniedId: 'member_redeny',
      ownerReadId: 'priv',
      sibEffectRank: 0,
      probeEffectRank: 0,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [create, ...upload, ownParent, w, alive, priv, reDenied, anon, ...(o.extra ?? [])],
  }
}
const rejects = (input: IntraTenantRbacInput, code: string, label: string): void => {
  const v = evaluateIntraTenantRbac(input)
  assert.equal(v.confirmed, false, `${label}: expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

test('@kernel c88-w0-k1 retired: the owner-uploaded binary child of a denied parent fails closed (never confirms)', () => {
  const retired = 'parent_read_gate_unproven_child_guard'
  rejects(gateInput(), retired, 'binary closure')
  // Multipart upload framing around the bytes is still the owner's upload under E: only the retirement rejects.
  const multipart = `--b0\r\ncontent-type: application/pdf\r\n\r\n${PDF}\r\n--b0--\r\n`
  rejects(gateInput({ upload: { requestBody: multipart } }), retired, 'multipart closure')
})

test('@kernel c88-w0-k1 FP T5-binary: a shared-child binary asset never binds the parent gate', () => {
  // (a) the bytes were uploaded as an org-level template, not under E (no lineage under E).
  const template = ownerEx({
    exchangeId: 'owner_template',
    seq: 3,
    method: 'POST',
    path: '/api/templates',
    requestHeaders: { cookie: 'sid=c88-owner', 'content-type': 'application/pdf' },
    requestBody: PDF,
    status: 201,
    responseJson: { id: 'tpl_51a0' },
  })
  rejects(
    gateInput({ upload: null, extra: [template] }),
    'parent_read_gate_no_custody_leaf',
    'template',
  )
  rejects(gateInput({ extra: [template] }), 'parent_read_gate_no_custody_leaf', 'also uploaded')
  // (b) the member was legitimately served the same bytes on another route.
  const memberCopy = ex(
    pdf({
      exchangeId: 'member_tpl',
      seq: 50,
      method: 'GET',
      path: '/api/templates/tpl_51a0/file',
      status: 200,
    }),
  )
  rejects(gateInput({ extra: [memberCopy] }), 'parent_read_gate_member_saw_entity', 'member copy')
  // (c) the owner is served the identical bytes under a different entity: a child shared across entities.
  const sibling = ownerEx(
    pdf({
      exchangeId: 'owner_sibling',
      seq: 45,
      method: 'GET',
      path: '/api/documents/doc_99ab02/file',
      status: 200,
    }),
  )
  rejects(gateInput({ extra: [sibling] }), 'parent_read_gate_no_custody_leaf', 'sibling entity')
})

test('@kernel c88-w0-k1 FP: member / late uploads, byte drift, and the clean twin all reject', () => {
  const memberHdr = { cookie: 'sid=c88-member', 'content-type': 'application/pdf' }
  rejects(
    gateInput({
      upload: { actorPersona: 'org-a:member', actorRole: 'member', requestHeaders: memberHdr },
    }),
    'parent_read_gate_no_custody_leaf',
    'member upload',
  )
  rejects(
    gateInput({ upload: { seq: 25 } }),
    'intervening_role_mutation',
    'upload inside the sandwich',
  )
  rejects(
    gateInput({ upload: { seq: 75 } }),
    'parent_read_gate_no_custody_leaf',
    'upload after the probe',
  )
  rejects(gateInput({ upload: null }), 'parent_read_gate_no_custody_leaf', 'server-generated bytes')
  const drift = PDF.replace('95000', '95001')
  rejects(
    gateInput({ probe: { responseBody: drift } }),
    'read_only_response_mismatch',
    'byte drift',
  )
  // Clean twin: the app enforces the parent gate on the child too.
  const twin = evaluateIntraTenantRbac(
    gateInput({
      probe: {
        status: 403,
        responseHeaders: {},
        responseJson: { error: 'forbidden' },
        responseBody: '{"error":"forbidden"}',
      },
    }),
  )
  assert.equal(twin.confirmed, false, twin.reason)
})

test('@kernel c88-w0-k1 R3-05 FP: re-spelled or unrecorded sightings of the bytes outside E reject', () => {
  const lib = (o: Partial<IntraTenantRbacExchange>): IntraTenantRbacExchange =>
    ex({
      exchangeId: 'member_lib',
      seq: 50,
      method: 'GET',
      path: '/api/library/b',
      status: 200,
      ...o,
    })
  const saw = 'parent_read_gate_member_saw_entity'
  rejects(gateInput({ extra: [lib({ responseJson: { content: PDF } })] }), saw, 'json-escaped')
  const b64 = Buffer.from(PDF).toString('base64')
  rejects(gateInput({ extra: [lib({ responseJson: { data: b64 } })] }), saw, 'base64')
  // An absent body is empty only under zero framing: binary custody planes drop bodies.
  const unrecorded = { responseHeaders: { ...PDF_HDR, 'content-length': String(PDF.length) } }
  rejects(gateInput({ extra: [lib(unrecorded)] }), saw, 'unrecorded member body')
  const ownerSib = ownerEx({
    ...unrecorded,
    exchangeId: 'own_sib',
    seq: 45,
    method: 'GET',
    path: '/api/documents/doc_99ab02/file',
    status: 200,
  })
  rejects(
    gateInput({ extra: [ownerSib] }),
    'parent_read_gate_no_custody_leaf',
    'unrecorded owner sibling',
  )
  // The member's own JSON-encoded copy of the bytes is a write outside E.
  const memberUp = ex({
    exchangeId: 'member_up',
    seq: 5,
    method: 'POST',
    path: '/api/me/files',
    requestHeaders: { cookie: 'sid=c88-member', 'content-type': 'application/json' },
    requestBody: { content: PDF },
    status: 201,
    responseJson: { id: 'f_1' },
  })
  rejects(gateInput({ extra: [memberUp] }), 'parent_read_gate_no_custody_leaf', 'member json copy')
})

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
  ['r305-c88-w0-k1-t5-binary-shared-child-fp', 'parent_read_gate_no_custody_leaf'],
  ['r305-c88-w0-k1-review-reencoded-member-sighting-fp', 'parent_read_gate_member_saw_entity'],
  // R3-05 review (S5S2): an owner upload under E served to the member passes every legacy leg; the retired terminal rejects.
  [
    'r305-review-s5s2-parent-gate-binary-member-readable-child-fp',
    'parent_read_gate_unproven_child_guard',
  ],
] as const

for (const [CORPUS_ID, code] of CORPUS_PINS)
  test(`@kernel c88-w0-k1 corpus pin ${CORPUS_ID} rejects under the parent_entity_read_gate premise`, () => {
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
      premise: {
        kind: 'parent_entity_read_gate',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: probe.path })
          .operationKey,
        requiredRole: 'owner',
        entityId: E,
        ownerParentId: 'own_parent',
        memberDeniedId: 'member_w',
        memberAliveId: 'member_alive',
        reDeniedId: 'member_redeny',
        ownerReadId: 'priv',
        sibEffectRank: 0,
        probeEffectRank: 0,
      },
      targetTenant: 'org-a',
      privilegedControlExchange: byId('priv'),
      anonExchanges: [byId('anon')],
      transcript: xs.filter(x => x.exchangeId !== 'prb'),
    }
    rejects(input, code, CORPUS_ID)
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
