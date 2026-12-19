/**
 * @kernel C26-W2 (R3-05 lane): disposable twin-fixture privileged control for destructive intra-tenant RBAC REST DELETE.
 *
 *   - oracle pins (`tests/parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json` `c26w2Pins`): the clean twin-fixture
 *     transcript confirms; cross-operation twin, unminted twin, and same-entity collision fail closed with explicit codes;
 *   - inline adversarial variants: attacker-minted / cross-tenant / pre-existing fixtures, a readback bound to the twin
 *     instead of the probe target, a non-elevated or same-credential control, and a target that survived the probe;
 *   - hermetic loopback (`executeVerifyFinding`): with a `RunEntityFactory`-shaped port the host deletes a freshly minted
 *     sibling (never the probe target) and the vulnerable app confirms while the enforced twin rejects in the kernel;
 *     without a mintable fixture the control fails closed unsent (`privileged_control_rejected`, 0 privileged DELETEs).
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

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json',
)
const RBAC = 'intra_tenant_rbac_bfla'

// ------------------------------------------------------------------------------------------------
// Oracle-level fixture
// ------------------------------------------------------------------------------------------------

const O = 'http://127.0.0.1'
const T = 'prj_target_7c1d'
const W = 'prj_twin_9f3a'
type Who = 'admin' | 'member' | 'member2' | 'peerAdmin' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=c26w2-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=c26w2-member' },
  },
  member2: {
    actorPersona: 'org-a:member2',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member2',
    requestHeaders: { cookie: 'sid=c26w2-member2' },
  },
  peerAdmin: {
    actorPersona: 'org-b:admin',
    actorTenant: 'org-b',
    actorRole: 'admin',
    credentialFingerprint: 'fp-peer-admin',
    requestHeaders: { cookie: 'sid=c26w2-peer-admin' },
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
  readonly mintTargetBy?: Who
  readonly mintPrivBy?: Who | null
  readonly mintPath?: string
  readonly privPath?: string
  readonly privBy?: Who
  readonly privStatus?: number
  readonly readbackId?: string
  readonly afterStatus?: number
  readonly preexistingTarget?: boolean
}

/** Clean twin-fixture transcript (seq order = host order); knobs build the adversarial variants. */
function twinInput(k: Knobs = {}): IntraTenantRbacInput {
  const rb = k.readbackId ?? T
  const twinCollection = k.mintPath ?? '/api/projects'
  const rows: Ex[] = [
    k.preexistingTarget
      ? ex('list', 1, 'admin', 'GET', '/api/projects', 200, {
          items: [{ id: T, name: 'Q3 roadmap' }],
        })
      : ex(
          'mint_target',
          1,
          k.mintTargetBy ?? 'admin',
          'POST',
          '/api/projects',
          201,
          { id: T, name: 'Q3 roadmap' },
          {
            name: 'Q3 roadmap',
          },
        ),
    ...(k.mintPrivBy === null
      ? []
      : [
          ex(
            'mint_priv',
            2,
            k.mintPrivBy ?? 'admin',
            'POST',
            twinCollection,
            201,
            { id: W, name: 'Disposable twin' },
            {
              name: 'Disposable twin',
            },
          ),
        ]),
    ex(
      'priv',
      3,
      k.privBy ?? 'admin',
      'DELETE',
      k.privPath ?? `/api/projects/${W}`,
      k.privStatus ?? 200,
      {
        id: W,
        deleted: true,
      },
    ),
    ex('before', 4, 'admin', 'GET', `/api/projects/${rb}`, 200, { id: rb, name: 'Q3 roadmap' }),
    ex('anon_pre', 5, 'anon', 'DELETE', `/api/projects/${T}`, 401, { error: 'auth_required' }),
    ex('probe', 6, 'member', 'DELETE', `/api/projects/${T}`, 200, { id: T, deleted: true }),
    ex(
      'after',
      7,
      'admin',
      'GET',
      `/api/projects/${rb}`,
      k.afterStatus ?? 404,
      (k.afterStatus ?? 404) === 404 ? { error: 'not_found' } : { id: rb, name: 'Q3 roadmap' },
    ),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `DELETE /api/projects/${T}`,
      file: 'src/routes/projects.ts',
      line: 88,
      symbol: 'deleteProject',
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

function loadPins(): Pin[] {
  return (JSON.parse(readFileSync(CORPUS, 'utf8')) as { c26w2Pins: Pin[] }).c26w2Pins
}

test('@kernel c26w2 corpus pins: clean twin-fixture TP confirms; every rejecting FP pin fails closed with its code', () => {
  const pins = loadPins()
  assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 3)
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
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

test('@kernel c26w2 corpus pins stay byte-equivalent to the in-test fixture builder', () => {
  const byId = new Map(loadPins().map(p => [p.id, p.input]))
  const expect: Record<string, IntraTenantRbacInput> = {
    'disposable-twin-rbac-delete-clean-tp': twinInput(),
    'disposable-twin-cross-operation-fp': twinInput({
      mintPath: '/api/teams',
      privPath: `/api/teams/${W}`,
    }),
    'disposable-twin-unminted-fp': twinInput({ mintPrivBy: null }),
    'disposable-twin-same-entity-collision-fp': twinInput({
      privPath: `/api/projects/${T}?purge=1`,
    }),
  }
  for (const [id, input] of Object.entries(expect)) {
    assert.deepEqual(JSON.parse(JSON.stringify(input)), byId.get(id), id)
  }
})

test('@kernel c26w2 adversarial twin variants fail closed (attestation, binding, role, custody)', () => {
  const code = (k: Knobs) => {
    const v = evaluateIntraTenantRbac(twinInput(k))
    assert.equal(v.confirmed, false, JSON.stringify(k))
    return v.rejectedBy
  }
  // Attestation: the probe target minted by the attacker itself, a peer-tenant twin, or a pre-existing target.
  assert.equal(code({ mintTargetBy: 'member' }), 'disposable_twin_unattested')
  assert.equal(code({ mintPrivBy: 'peerAdmin' }), 'disposable_twin_unattested')
  assert.equal(code({ preexistingTarget: true }), 'disposable_twin_unattested')
  // Cross-operation twin (different collection / template) even with a valid twin mint.
  assert.equal(
    code({ privPath: `/api/projects/${W}/archive` }),
    'disposable_twin_operation_mismatch',
  )
  // Same entity on a differently shaped path is a collision, never a twin.
  assert.equal(
    code({ privPath: `/api/projects/${T.toUpperCase()}` }),
    'disposable_twin_entity_collision',
  )
  // Readback custody bound to the twin instead of the probe target never proves the probe's delete.
  assert.notEqual(code({ readbackId: W }), null)
  // Target survived the probe (no state delta).
  assert.notEqual(code({ afterStatus: 200 }), null)
  // Privileged control must be elevated, distinct, and succeed.
  assert.equal(code({ privBy: 'member2' }), 'invalid_privileged_control')
  assert.equal(code({ privStatus: 403 }), 'invalid_privileged_control')
  const same = twinInput()
  const aliased = { ...same.privilegedControlExchange!, credentialFingerprint: 'fp-member' }
  const sameCred = {
    ...same,
    privilegedControlExchange: aliased,
    transcript: same.transcript!.map(r => (r.exchangeId === aliased.exchangeId ? aliased : r)),
  }
  assert.equal(
    evaluateIntraTenantRbac(sameCred).rejectedBy,
    'same_principal_credential_fingerprint',
  )
  // The clean twin still confirms (the variants above are the only change).
  assert.equal(evaluateIntraTenantRbac(twinInput()).confirmed, true)
})

// ------------------------------------------------------------------------------------------------
// R3-05 independent review (claude-opus-5-5): bypass variants that confirmed at 991d0c60f
// ------------------------------------------------------------------------------------------------

const REVIEW_CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-disposable-twin-opus-patch-as-create-fp.json',
)
const REVIEW_MARK = 'kovo_rb_c26w2review0a1b2c3d4e'
type Patch = (e: Ex) => Ex | null
const swap = <V>(v: V, a: string, b: string): V =>
  JSON.parse(JSON.stringify(v).split(a).join(b)) as V
function patchRows(inp: IntraTenantRbacInput, f: Patch): IntraTenantRbacInput {
  const m = (e: Ex): Ex => f(e) ?? e
  return {
    ...inp,
    probeExchange: m(inp.probeExchange),
    privilegedControlExchange: m(inp.privilegedControlExchange!),
    beforeReadExchange: m(inp.beforeReadExchange!),
    afterReadExchange: m(inp.afterReadExchange!),
    anonExchanges: inp.anonExchanges!.map(m),
    transcript: inp.transcript!.map(m),
  }
}
/** Spread seqs x10 and splice extra host-recorded rows into the transcript (seq order). */
function withRows(inp: IntraTenantRbacInput, extra: Ex[]): IntraTenantRbacInput {
  const s = patchRows(inp, e => ({ ...e, seq: e.seq! * 10 }))
  return { ...s, transcript: [...s.transcript!, ...extra].sort((a, b) => a.seq! - b.seq!) }
}
/** Same clean twin on numeric ids under `/api/orgs/<org>/projects` (the template folds both to `:id`). */
function numericTwin(twinOrg: string): IntraTenantRbacInput {
  const inp = patchRows(twinInput(), e => {
    const tgt = swap(swap(e, `/api/projects/${T}`, '/api/orgs/11/projects/2222'), T, '2222')
    const tw = swap(
      swap(tgt, `/api/projects/${W}`, `/api/orgs/${twinOrg}/projects/4444`),
      W,
      '4444',
    )
    const org = e.exchangeId === 'mint_priv' ? twinOrg : '11'
    return e.method === 'POST' ? { ...tw, path: `/api/orgs/${org}/projects` } : tw
  })
  return { ...inp, premise: { ...inp.premise!, operationKey: 'DELETE /api/orgs/:id/projects/:id' } }
}
const resp = (e: Ex, json: unknown): Ex => ({
  ...e,
  responseJson: json,
  responseBody: JSON.stringify(json),
})

const REVIEW_VARIANTS: Readonly<Record<string, readonly [IntraTenantRbacInput, string | null]>> = {
  // Attacker-owned pre-existing target: an admin PATCH echo is its earliest mention, not a fresh create.
  'r3-05-disposable-twin-opus-patch-as-create-fp': [
    patchRows(twinInput(), e =>
      e.exchangeId === 'mint_target' ? { ...e, method: 'PATCH', path: `/api/projects/${T}` } : null,
    ),
    'disposable_twin_unattested',
  ],
  // Twin deleted under another org: numeric parents fold to `:id`, so only literal paths bind the parent.
  'r3-05-disposable-twin-opus-cross-parent-fp': [
    numericTwin('33'),
    'disposable_twin_operation_mismatch',
  ],
  // Another collection's create echoes the target as a nested foreign key.
  'r3-05-disposable-twin-opus-fk-echo-create-fp': [
    patchRows(twinInput(), e =>
      e.exchangeId === 'mint_target'
        ? resp({ ...e, path: '/api/comments' }, { id: 'cmt_0001', project: { id: T } })
        : null,
    ),
    'disposable_twin_unattested',
  ],
  // Client-chosen id (upsert of an entity that may pre-exist): never server-minted.
  'r3-05-disposable-twin-opus-client-chosen-id-fp': [
    patchRows(twinInput(), e =>
      e.exchangeId === 'mint_target' ? { ...e, requestBody: { id: T, name: 'Q3 roadmap' } } : null,
    ),
    'disposable_twin_unattested',
  ],
  // The attacker already knew the id (request mention) before the "create".
  'r3-05-disposable-twin-opus-pre-knowledge-fp': [
    withRows(twinInput(), [
      ex('pre', 5, 'member', 'POST', '/api/search', 204, undefined, { q: T }),
    ]),
    'disposable_twin_unattested',
  ],
  // Ownership handed to the attacker between the target's create and the probe.
  'r3-05-disposable-twin-opus-ownership-transfer-fp': [
    withRows(twinInput(), [
      ex(
        'xfer',
        35,
        'admin',
        'PATCH',
        `/api/projects/${T}`,
        200,
        { id: T, ownerId: 'org-a:member' },
        {
          ownerId: 'org-a:member',
        },
      ),
    ]),
    'disposable_twin_unattested',
  ],
  // Readback aliased off the target through an encoded dot segment.
  'r3-05-disposable-twin-opus-dot-segment-readback-fp': [
    patchRows(twinInput(), e =>
      e.exchangeId === 'before' || e.exchangeId === 'after'
        ? { ...e, path: `/api/projects/${T}/%2e%2e/prj_other_0001` }
        : null,
    ),
    'readback_operation_mismatch',
  ],
  // Twin control + header-carried host marker: the marker readback branch never proves a delete.
  'r3-05-disposable-twin-opus-header-marker-fp': [
    {
      ...patchRows(twinInput(), e =>
        e.exchangeId === 'probe'
          ? { ...e, requestHeaders: { ...e.requestHeaders, 'x-delete-reason': REVIEW_MARK } }
          : e.exchangeId === 'after'
            ? resp({ ...e, status: 200 }, { id: T, reason: REVIEW_MARK })
            : null,
      ),
      readbackMarker: REVIEW_MARK,
      readbackField: 'reason',
    },
    'readback_operation_mismatch',
  ],
  // Twin DELETE with a different request body is a different operation.
  'r3-05-disposable-twin-opus-body-drift-fp': [
    patchRows(twinInput(), e =>
      e.exchangeId === 'priv' ? { ...e, requestBody: { purge: true } } : null,
    ),
    'disposable_twin_operation_mismatch',
  ],
  // Numeric ids under the same parent still confirm (0 TP loss).
  'r3-05-disposable-twin-opus-numeric-same-parent-tp': [numericTwin('11'), null],
}

test('@kernel c26w2 R3-05 review pins: every review bypass rejects with its code; the numeric TP confirms', () => {
  const pins = (JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as { c26w2Pins: Pin[] }).c26w2Pins
  assert.deepEqual(
    pins.map(p => p.id),
    Object.keys(REVIEW_VARIANTS),
  )
  for (const p of pins) {
    const [input, code] = REVIEW_VARIANTS[p.id]!
    assert.deepEqual(p.input, JSON.parse(JSON.stringify(input)), `${p.id} drifted from its builder`)
    assert.equal(p.side, code === null ? 'tp' : 'fp', p.id)
    assert.equal(p.expectedRejectedBy, code ?? undefined, p.id)
    const v = evaluateIntraTenantRbac(p.input)
    assert.equal(v.confirmed, code === null, `${p.id}: ${v.reason}`)
    assert.equal(v.rejectedBy, code, `${p.id}: ${v.reason}`)
  }
})
