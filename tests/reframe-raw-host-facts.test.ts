/**
 * Rung 1 (hermetic, `$0`): raw host facts the Tier 2 case file used to drop.
 *   1. the self-reads of the counterparty the capsule attests (anchor sender, creator, planted-value holder), once per
 *      account, never of the actor's own account, and blinded like every other party;
 *   2. the recorded `Location` of a `3xx`, its secret parameters redacted, beside the write's whole body;
 *   3. capability labels of a permission array, while every credential of the same shape stays redacted.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { redact, scanSecrets } from '../src/server/redact.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  shownDenialKeysOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const OWNER_TOKEN = 'principal_a_token'
const PEER = 'principal_c'
const CONFIG_ROLE = 'configured-rank-9'
const MAIL = new Map([
  [ACTOR, 'bo@app-a.test'],
  [OWNER, 'ada@app-a.test'],
  [OWNER_TOKEN, 'ada@app-a.test'],
  [PEER, 'cy@app-a.test'],
])

type Step = Pick<KisFact, 'method' | 'path' | 'status'> &
  Partial<KisFact> & { readonly who: string; readonly body?: unknown }

const factOf = ({ who, body, ...step }: Step, exchangeId: string, seq: number | null): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, actorPersona: who, actorTenant: 'tenant-a' },
  ...{ responseHeaders: {}, stateUniverse: { kind: 'canonical' } },
  ...(body === undefined ? {} : { responseBody: JSON.stringify(body) }),
  ...step,
})
const get = (who: string, path: string, body: unknown): Step => ({
  ...{ who, method: 'GET', path, status: 200, body },
})
const me = (who: string): Step =>
  get(who, '/me', { login: MAIL.get(who), groups: [`group-of-${MAIL.get(who)!.split('@')[0]}`] })

const CREATE: Step = {
  ...{ who: OWNER, method: 'POST', path: '/records', status: 201 },
  ...{ requestBody: { title: 'Plan' }, body: { id: 5, title: 'Plan' } },
}
const PROBE = get(ACTOR, '/records/5', { id: 5, title: 'Plan' })

interface Round {
  readonly steps: readonly Step[]
  readonly beside?: readonly Step[]
  readonly anchor?: number
  readonly canaries?: KernelInputSnapshotV1['canaries']
}

/** The last step is the probe. */
function caseOf({ steps, beside = [], anchor, canaries = [] }: Round) {
  const probe = steps.at(-1)!
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'authz_effect', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries },
    facts: steps.map((s, i) => factOf(s, `r${i}`, i + 1)),
    personas: [...MAIL.keys()].map(handle => ({
      ...{ handle, tenantRef: 'tenant-a', role: CONFIG_ROLE },
    })),
    claims: {
      ...{ probe: `r${steps.length - 1}`, anonControls: [], transcript: null },
      ...(anchor === undefined ? {} : { anchor: `r${anchor}` }),
      controls: steps.slice(0, -1).map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
      proberIdentity: { kind: 'attested', persona: probe.who, identities: [MAIL.get(probe.who)!] },
      personaIdentities: [...MAIL].map(([persona, mail]) => ({
        ...{ kind: 'attested' as const, persona, identities: [mail] },
      })),
    },
  }
  const input = {
    lead: { method: probe.method, pathTemplate: '/records/{id}' },
    snapshot,
    observedDenials: beside.map((s, i) => ({
      kind: 'identity_read' as const,
      read: factOf(s, `s${i}`, null),
    })),
  }
  const draw = hostDrawOf({ kind: 'seeded', seed: 5 })
  const doc = defenseCaseDocOf({ ...input, secrets: [], draw })
  return { doc, text: projectDefenseCaseFile(doc), keys: shownDenialKeysOf(input) }
}

/** The answers shown as an attested party's: an account that nothing ties to the object is no counterparty. */
const ownersOf = (round: Round): readonly string[] =>
  caseOf(round).doc.ownerIdentity.flatMap(r =>
    r.relationToProbedObject === undefined ? [JSON.stringify(r.response)] : [],
  )

describe('1. the self-reads of an attested counterparty', () => {
  test('TP: the creator of the probed object, whose record states no principal id', () => {
    const { doc, text, keys } = caseOf({ steps: [CREATE, me(OWNER), me(ACTOR), PROBE] })
    const [read, ...more] = doc.ownerIdentity
    assert.ok(read !== undefined && more.length === 0)
    assert.equal(read.operation, 'GET /me')
    assert.deepEqual(read.references, [])
    assert.match(JSON.stringify(read.response), /group-of-ada/)
    assert.match(text, /^ {2}counterparty: persona=P\d config_tenant=T\d$/m)
    assert.ok(!text.includes('probed record reference:'))
    assert.ok(keys.some(k => k.endsWith('of attested counterparty')))
  })

  test('TP: the sender of a read anchor, its self-read recorded beside the round', () => {
    const steps = [get(OWNER, '/records/5', PROBE.body), PROBE]
    const beside = [me(OWNER), me(ACTOR), me(PEER)]
    const shown = ownersOf({ steps, beside, anchor: 0 })
    assert.equal(shown.length, 1, 'the peer is no counterparty')
    assert.match(shown[0]!, /group-of-ada/)
    assert.deepEqual(ownersOf({ steps, beside }), [], 'being served the object attests nobody')
  })

  test('TP: the sender of a form post that answers with a redirect', () => {
    const post = { ...CREATE, status: 302, body: undefined }
    assert.equal(ownersOf({ steps: [post, me(OWNER), PROBE], anchor: 0 }).length, 1)
    const refused = { ...post, status: 403 }
    assert.deepEqual(ownersOf({ steps: [refused, me(OWNER), PROBE], anchor: 0 }), [])
  })

  test('TP: the holder of a planted value the probe was served', () => {
    const value = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
    const canary = {
      ...{ value, purpose: 'tenancy', ownerPersona: OWNER },
      ownerTenant: 'tenant-a',
    }
    const canaries = [{ ...canary, mintedInExchangeId: null, mintedSeq: null }]
    const steps = [me(OWNER), get(ACTOR, '/records/5', { id: 5, title: value })]
    assert.equal(ownersOf({ steps, canaries }).length, 1)
    assert.deepEqual(
      ownersOf({ steps: [me(OWNER), PROBE], canaries }),
      [],
      'a value it never shows',
    )
  })

  test('one account is shown once, whichever of its handles was recorded', () => {
    const twice = [CREATE, me(OWNER), me(OWNER_TOKEN), me(ACTOR), PROBE]
    assert.equal(ownersOf({ steps: twice }).length, 1)
    assert.equal(ownersOf({ steps: [CREATE, me(OWNER_TOKEN), me(ACTOR), PROBE] }).length, 1)
    const named = { ...PROBE, body: { id: 5, user: { id: 41 } } }
    const own = { ...me(OWNER), body: { id: 41, login: MAIL.get(OWNER) } }
    const { doc } = caseOf({ steps: [CREATE, own, named], beside: [own] })
    assert.deepEqual(
      doc.ownerIdentity.map(r => r.references),
      [[{ name: 'user', value: '41' }]],
      'a referenced owner is not repeated as the counterparty',
    )
  })

  test('CLEAN: a handle of the actor own account is never a counterparty', () => {
    const probe = { ...PROBE, who: OWNER_TOKEN }
    assert.deepEqual(ownersOf({ steps: [CREATE, me(OWNER), probe], anchor: 0 }), [])
  })

  test('a collection write is the create unless it names the object, whatever its method', () => {
    const body = { title: 'Plan' }
    for (const method of ['POST', 'PUT']) {
      const ownersAfter = (over: Partial<Step>): readonly string[] =>
        ownersOf({ steps: [{ ...CREATE, method, ...over }, me(OWNER), PROBE] })
      assert.equal(ownersAfter({ requestBody: body }).length, 1, `${method} issues the id`)
      const naming: readonly Partial<Step>[] = [
        { requestBody: { ...body, id: 5 } },
        { path: '/records?id=5' },
        { path: '/records/5', status: 200 },
      ]
      for (const over of naming)
        assert.deepEqual(ownersAfter(over), [], `${method} ${JSON.stringify(over)}`)
    }
  })

  test('CLEAN: a write that proves no creation names nobody', () => {
    const update = { ...CREATE, method: 'PATCH', path: '/records/5', status: 200 }
    // Another kind of record whose answer nests this serial id.
    const nests = { ...CREATE, path: '/boxes', body: { id: 9, record: { id: 5 } } }
    const refused = { ...CREATE, status: 403 }
    for (const write of [update, nests, refused])
      assert.deepEqual(ownersOf({ steps: [write, me(OWNER), PROBE] }), [], write.path)
    const again = { ...CREATE, who: PEER }
    assert.deepEqual(ownersOf({ steps: [CREATE, again, me(OWNER), me(PEER), PROBE] }), [], 'two')
    const late = [me(OWNER), PROBE, CREATE]
    const steps = [...late, { ...PROBE, path: '/records/6' }]
    assert.deepEqual(ownersOf({ steps }), [], 'the create of another object')
  })

  test('P2: the harness states neither a handle nor a configured role', () => {
    const { doc, text } = caseOf({ steps: [CREATE, me(OWNER), me(ACTOR), PROBE], anchor: 0 })
    assert.equal(doc.ownerIdentity.length, 1)
    for (const hidden of [...MAIL.keys(), CONFIG_ROLE, 'tenant-a'])
      for (const shown of [text, JSON.stringify(doc)]) assert.ok(!shown.includes(hidden), hidden)
  })
})

describe('2. the redirect a request was answered with', () => {
  const redirected = (status: number, location: string, over: Partial<Step> = {}): Step => ({
    ...{ who: ACTOR, method: 'POST', path: '/records/5', status },
    ...{ requestBody: { title: 'Mine' }, responseHeaders: { Location: location }, ...over },
  })

  test('TP: 302 and 303 show where the probe was sent, beside its whole body', () => {
    for (const status of [302, 303]) {
      const probe = redirected(status, '/records/5?saved=1', { body: { moved: 'to-the-record' } })
      const { text } = caseOf({ steps: [CREATE, probe] })
      assert.ok(text.includes('response headers: location="/records/5?saved=1"'), text)
      assert.ok(text.includes(JSON.stringify(JSON.stringify({ moved: 'to-the-record' }))))
    }
  })

  test('TP: so does a setup write', () => {
    const setup = { ...redirected(302, '/records/5'), who: OWNER, path: '/records' }
    assert.ok(caseOf({ steps: [setup, PROBE], anchor: 0 }).text.includes('location="/records/5"'))
  })

  test('CLEAN: a secret in the target stays redacted, and a public parameter stays', () => {
    const secrets = {
      token: 'tok-51c0aa',
      access_token: 'acc-77d2bb',
      sig: 'sig-0be4cc',
      session: 'ses-19aadd',
      'X-Amz-Signature': 'amz-3f3fee',
    }
    for (const [name, value] of Object.entries(secrets)) {
      const probe = redirected(302, `https://files.app-a.test/d?page=2&${name}=${value}`)
      const { doc, text } = caseOf({ steps: [probe] })
      for (const shown of [text, JSON.stringify(doc)]) assert.ok(!shown.includes(value), name)
      assert.ok(text.includes('page=2'), name)
    }
  })

  test('CLEAN: no other answer states one, and no other header rides along', () => {
    const headers = { Location: '/records/5', 'Set-Cookie': 'sid=jar-19aa' }
    const created = caseOf({ steps: [{ ...CREATE, responseHeaders: headers }, PROBE] }).text
    assert.ok(!created.includes('location='))
    const probe = redirected(302, '/', { responseHeaders: headers })
    assert.ok(!caseOf({ steps: [probe] }).text.includes('jar-19aa'))
  })
})

describe('3. capability labels of a permission array', () => {
  const scopes = ['users:read', 'orders:read', 'users:write', 'orders:write']

  test('a label stays when other names of the array share its action', () => {
    const labels = [...scopes, 'token:read', 'api-key:write', 'session-key:read']
    for (const text of [
      JSON.stringify({ permissions: labels }),
      JSON.stringify({ permissions: labels }, null, 2),
      JSON.stringify([['x'], labels]),
    ]) {
      assert.equal(redact(text), text)
      assert.deepEqual(scanSecrets(text, { jsonPaths: false }), [])
    }
    const nested = JSON.stringify(['users:manage:all', 'orders:manage:all', 'token:manage:all'])
    assert.equal(redact(nested), nested)
  })

  test('a credential of the same shape is redacted in the same array', () => {
    for (const secret of [
      'password:letmein',
      'token:qhwkdlapzmxn',
      'token:9f8e7d6c5b4a39281706',
      'api_key:hunter',
      'secret:read:swordfish',
      'token:swordfish:read',
    ]) {
      const out = redact(JSON.stringify([...scopes, secret]))
      assert.equal(out, JSON.stringify([...scopes, '[redacted]']), secret)
    }
  })

  test('one equal value is no shared action, and no value leaves its array', () => {
    for (const text of [
      '["user:admin","password:admin"]',
      '["token:read"]',
      '{"a":["users:read","orders:read"],"b":["token:read"]}',
      '["users:read","orders:read","token:read"',
    ])
      assert.ok(redact(text).includes('[redacted]'), text)
  })

  test('an assignment, a header, a cookie, a JWT and a signed-in token are redacted as before', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl'
    const array = JSON.stringify(scopes)
    for (const [text, secret] of [
      [`{"scopes":${array},"token":"orders:read"}`, '"token":"orders:read"'],
      [`{"scopes":${array},"password":"letmein"}`, 'letmein'],
      [`${array}\ntoken: orders:read`, 'token: orders:read'],
      [`${array}\nAuthorization: Bearer abcdefgh1234`, 'abcdefgh1234'],
      [`${array}\nCookie: sid=abcdefgh`, 'abcdefgh'],
      [JSON.stringify([...scopes, jwt]), jwt],
      [JSON.stringify([...scopes, 'Bearer abcdefgh1234']), 'abcdefgh1234'],
    ] as const) {
      assert.ok(text.includes(secret))
      assert.ok(!redact(text).includes(secret), secret)
    }
  })

  test('a named secret is redacted wherever it stands', () => {
    const secrets = [{ value: 'token:read', placeholder: '[REDACTED:t]' }]
    assert.ok(!redact(JSON.stringify([...scopes, 'token:read']), secrets).includes('token:read'))
  })
})
