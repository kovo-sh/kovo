/**
 * KIS sanitization contract (`src/server/verify/replay/kis-sanitize.ts`): credential headers and bearer / cookie
 * secrets leave the capsule as equality-preserving fingerprints or redaction, host-attested custody headers are
 * fingerprinted by the kernel's own principal-credential predicate, and every structural field `check-kis-flips`
 * replays (ids, order stamps, actors, claims, fresh-tenant attestation) survives verbatim. Idempotent.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sanitizeKernelInputSnapshotWith } from '../src/server/verify/replay/kis-sanitize.ts'

const CANARY = 'kovo-canary-7f3a9c21d4e8'
const BEARER_A = 'Bearer opaque-alpha-credential-0001'
const BEARER_B = 'Bearer opaque-beta-credential-0002'
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/api/items/1',
  status: 200,
  actorPersona: 'alice',
  actorTenant: 't-a',
  ...over,
})

const snapshot = (facts: readonly KisFact[]): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: 'op-1',
  outcome: 'rejected',
  reasonCode: 'probe_not_substantive',
  failedStage: null,
  facts,
  personas: [{ handle: 'alice', tenantRef: 't-a', role: 'member' }],
  claims: {
    mode: 'read',
    probe: 'x2',
    anchor: 'x1',
    anonControls: [],
    controls: ['x1'],
    transcript: ['x1', 'x2'],
    victimCanary: CANARY,
  },
  canaries: [
    {
      value: CANARY,
      purpose: 'victim',
      ownerPersona: 'alice',
      ownerTenant: 't-a',
      mintedInExchangeId: 'x1',
      mintedSeq: 1,
    },
  ],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'probe_not_substantive',
    rejectedBy: 'tenancy',
    reason: `saw ${JWT}`,
  },
})

const facts = [
  fact({
    exchangeId: 'x1',
    requestHeaders: {
      authorization: BEARER_A,
      cookie: 'sid=s3cr3t-session-a',
      'x-persona-pin': 'pin-a-9183',
    },
    attestedAuthHeaders: ['x-persona-pin'],
    responseBody: `{"note":"${CANARY}","token":"${JWT}"}`,
    sentOrder: 3,
    doneOrder: 4,
    credentialFingerprint: ' Alice-FP ',
  }),
  fact({
    exchangeId: 'x2',
    seq: 2,
    actorPersona: 'bob',
    actorTenant: 't-b',
    requestHeaders: {
      authorization: BEARER_B,
      'x-persona-pin': 'pin-b-5521',
      accept: 'application/json',
    },
    requestBody: { password: 'hunter2-plain', pass: 'p-plain', title: CANARY },
    credentialFingerprint: 'alice-fp',
  }),
  fact({
    exchangeId: 'x3',
    seq: 3,
    requestHeaders: { authorization: BEARER_A, 'x-persona-pin': 'pin-a-9183' },
  }),
]

test('the facade binds the kernel masked-credential predicate into the one kis-sanitize implementation', () => {
  const input = snapshot(facts)
  const never = sanitizeKernelInputSnapshotWith(() => false, input)
  assert.deepEqual(
    sanitizeKernelInputSnapshot(input),
    never,
    'no unmasked credential: identical projection',
  )
  const masked = snapshot([fact({ exchangeId: 'm1', requestHeaders: { authorization: '***' } })])
  assert.equal(sanitizeKernelInputSnapshot(masked).facts[0]!.requestHeaders!.authorization, '***')
  const raw = sanitizeKernelInputSnapshotWith(() => false, masked).facts[0]!.requestHeaders!
    .authorization!
  assert.ok(
    raw.startsWith('kis-fp-'),
    'without the kernel predicate a placeholder would be fingerprinted',
  )
})

test('credential headers and bearer / cookie / JWT secrets leave the capsule; equality is preserved', () => {
  const out = sanitizeKernelInputSnapshot(snapshot(facts))
  const json = JSON.stringify(out)
  for (const secret of [
    'opaque-alpha',
    'opaque-beta',
    's3cr3t-session-a',
    JWT,
    'hunter2-plain',
    'p-plain',
  ])
    assert.ok(!json.includes(secret), `leaked ${secret.slice(0, 6)}...`)
  const [a, b, a2] = out.facts
  assert.ok(a!.requestHeaders!.authorization!.startsWith('Bearer kis-fp-'))
  assert.equal(
    a!.requestHeaders!.authorization,
    a2!.requestHeaders!.authorization,
    'same credential -> same fingerprint',
  )
  assert.notEqual(
    a!.requestHeaders!.authorization,
    b!.requestHeaders!.authorization,
    'distinct credentials stay distinct',
  )
  // A credential `Cookie` keeps its pair names (guest-jar custody reads them) and fingerprints each value.
  assert.match(a!.requestHeaders!.cookie!, /^sid=kis-fp-[0-9a-f]{16}$/)
  assert.equal(
    b!.requestHeaders!.accept,
    'application/json',
    'non-credential headers stay verbatim',
  )
  assert.equal(
    a!.credentialFingerprint,
    b!.credentialFingerprint,
    'kernel-normalized fingerprints compare equal',
  )
  assert.ok(a!.credentialFingerprint!.startsWith('kis-fp-'))
})

test('host-attested custody headers are fingerprinted by the kernel principal predicate; unattested ones are not', () => {
  const out = sanitizeKernelInputSnapshot(snapshot(facts))
  const [a, b, a2] = out.facts
  assert.ok(
    a!.requestHeaders!['x-persona-pin']!.startsWith('kis-fp-'),
    'attested custody header fingerprinted',
  )
  assert.equal(
    b!.requestHeaders!['x-persona-pin'],
    'pin-b-5521',
    'unattested (no custody) header is free text',
  )
  // Attestation is per exchange (x3 custodies nothing), but a credential is a property of its value: persona A's
  // custodied pin replayed on x3 never stays verbatim and still compares equal to x1's on replay.
  assert.equal(
    a2!.requestHeaders!['x-persona-pin'],
    a!.requestHeaders!['x-persona-pin'],
    'a custodied credential value is fingerprinted on every exchange that carries it',
  )
  assert.equal(a2!.attestedAuthHeaders, undefined, 'attestation is per exchange')
  assert.deepEqual(a!.attestedAuthHeaders, ['x-persona-pin'])
})

test('structural KIS fields and host-minted canaries survive verbatim', () => {
  const input = snapshot(facts)
  const out = sanitizeKernelInputSnapshot(input)
  assert.deepEqual(out.claims, input.claims)
  assert.deepEqual(out.canaries, input.canaries)
  assert.deepEqual(out.personas, input.personas)
  for (const k of [
    'schemaVersion',
    'oracle',
    'opId',
    'outcome',
    'reasonCode',
    'failedStage',
  ] as const)
    assert.equal(out[k], input[k], k)
  out.facts.forEach((f, i) => {
    const src = input.facts[i]!
    for (const k of [
      'exchangeId',
      'seq',
      'origin',
      'method',
      'path',
      'status',
      'actorPersona',
      'actorTenant',
    ] as const)
      assert.equal(f[k], src[k], `${src.exchangeId}.${k}`)
    assert.equal(f.sentOrder, src.sentOrder)
    assert.equal(f.doneOrder, src.doneOrder)
  })
  assert.ok(out.facts[0]!.responseBody!.includes(CANARY), 'canary shielded from redaction')
  assert.equal((out.facts[1]!.requestBody as Record<string, string>).title, CANARY)
  assert.ok(!out.verdict.reason.includes(JWT))
})

test('masked credential placeholders stay verbatim and sanitization is idempotent', () => {
  const masked = snapshot([
    fact({ exchangeId: 'm1', requestHeaders: { authorization: '[redacted]' } }),
  ])
  assert.equal(
    sanitizeKernelInputSnapshot(masked).facts[0]!.requestHeaders!.authorization,
    '[redacted]',
  )
  const once = sanitizeKernelInputSnapshot(snapshot(facts))
  assert.deepEqual(sanitizeKernelInputSnapshot(once), once)
})

test('DB-BINDING: db_create_span host-signed reads ride verbatim; every other ledger string still scrubs', () => {
  // A host-signed read whose cell spelling is credential-shaped: redacting it would break `capture.digest`.
  const read = (phase: string) => ({
    snapshotId: `ep-1:${phase}`,
    epochId: 'ep-1',
    phase,
    span: { startOrder: 1, endOrder: 2 },
    catalogDigest: 'c'.repeat(64),
    tables: ['notes'],
    capture: {
      kind: 'complete',
      rows: [
        {
          table: 'notes',
          pk: '43',
          presence: 'present',
          owner: { kind: 'owned', principal: 'alice', tenant: 't-a' },
          cells: [
            {
              column: 'api_token',
              valueClass: 'text',
              value: { kind: 'text', spelling: `Bearer ${JWT}` },
            },
          ],
        },
      ],
      rowCount: 1,
      digest: 'd'.repeat(64),
    },
    hostSignature: 'e'.repeat(64),
  })
  const span = {
    kind: 'db_owner_create',
    canary: CANARY,
    createExchangeId: 'x1',
    probeExchangeId: 'x2',
    sCreatePre: read('sCreatePre'),
    sCreatePost: read('sCreatePost'),
    sPreProbe: read('sPreProbe'),
    sPostProbe: { kind: 'read', fact: read('sPostProbe') },
    originQuiesce: { kind: 'unobserved' },
  }
  const anchor = { exchangeId: 'x2', sentOrder: 5, doneOrder: 6 }
  const bindingLedger = {
    entries: [
      {
        observation: { kind: 'db_create_span', owner: 'alice', create: 'x1', probe: 'x2', span },
        anchor,
      },
      { observation: { kind: 'owner_create', owner: 'alice', create: `x1 ${BEARER_B}` }, anchor },
    ],
    refusals: [
      {
        claim: { kind: 'db_create_span', span },
        code: 'not_host_ordered',
        detail: `saw ${BEARER_A}`,
      },
      {
        claim: { kind: 'owner_create', create: `x1 ${BEARER_B}` },
        code: 'exchange_unknown',
        detail: 'x',
      },
    ],
    principals: [],
  } as unknown as NonNullable<KernelInputSnapshotV1['bindingLedger']>
  const out = sanitizeKernelInputSnapshot({ ...snapshot(facts), bindingLedger })
  const l = out.bindingLedger!
  const e0 = l.entries[0]!.observation
  assert.ok(e0.kind === 'db_create_span')
  assert.deepStrictEqual(e0.span, span, 'the host-signed span is byte-exact')
  assert.deepStrictEqual(l.refusals[0]!.claim, { kind: 'db_create_span', span })
  assert.ok(!l.refusals[0]!.detail.includes('opaque-alpha'), 'a refusal detail still scrubs')
  assert.ok(
    !JSON.stringify(l.entries[1]).includes('opaque-beta'),
    'other ledger entries still scrub',
  )
  assert.ok(!JSON.stringify(l.refusals[1]).includes('opaque-beta'), 'other refusals still scrub')
  assert.deepStrictEqual(sanitizeKernelInputSnapshot(out), out, 'idempotent')
})

test('own `__proto__` keys survive sanitization as own properties, with their values still scrubbed', () => {
  // `JSON.parse` defines `__proto__` as an own key, exactly as a recorded wire body or header record carries it.
  const own = (json: string) => JSON.parse(json)
  const input = snapshot([
    fact({
      exchangeId: 'p1',
      requestHeaders: own('{"__proto__":"plain","accept":"application/json"}'),
      requestBody: own(
        '{"__proto__":{"id":"n-1","password":"hunter2-plain"},"list":[{"__proto__":"x"}]}',
      ),
    }),
  ])
  const out = sanitizeKernelInputSnapshot(input).facts[0]!
  const headers = out.requestHeaders!
  const body = out.requestBody as Record<string, unknown>
  assert.deepEqual(Object.entries(headers), [
    ['__proto__', 'plain'],
    ['accept', 'application/json'],
  ])
  assert.deepEqual(Object.keys(body), ['__proto__', 'list'])
  assert.equal(Object.getPrototypeOf(body), Object.prototype, 'the prototype is never rewritten')
  const nested = Object.getOwnPropertyDescriptor(body, '__proto__')!.value
  assert.equal(nested.id, 'n-1')
  assert.match(nested.password, /^kis-fp-[0-9a-f]{16}$/)
  assert.equal(JSON.stringify(body.list), '[{"__proto__":"x"}]')
})

test('secrets at depth 40 are redacted, shared references stay sanitized and a cycle fails closed', () => {
  const deep = (leaf: unknown): unknown => {
    let out = leaf
    for (let i = 0; i < 40; i += 1) out = i % 2 === 0 ? { child: out } : [out]
    return out
  }
  const shared = { password: 'hunter2-shared' }
  const out = sanitizeKernelInputSnapshot(
    snapshot([
      fact({
        exchangeId: 'x1',
        requestBody: deep({ password: 'hunter2-deep', note: `saw ${JWT}`, title: CANARY }),
        responseJson: [shared, shared],
      }),
    ]),
  )
  const json = JSON.stringify(out.facts)
  for (const secret of ['hunter2-deep', 'hunter2-shared', JWT])
    assert.equal(json.includes(secret), false, secret)
  assert.ok(json.includes(CANARY), 'the canary leaf survives at depth 40')
  assert.equal(json.match(/"password":"kis-fp-/g)?.length, 3)

  const cyclic: Record<string, unknown> = { password: 'hunter2-cycle' }
  cyclic.self = cyclic
  assert.throws(
    () => sanitizeKernelInputSnapshot(snapshot([fact({ exchangeId: 'x1', requestBody: cyclic })])),
    /cyclic/,
  )
})

test('a canary embedded in a credential slot value survives; every other byte of the value is fingerprinted', () => {
  const embedded = `s3cr3t-a ${CANARY}/tail-b`
  const input = snapshot([
    fact({
      exchangeId: 'x1',
      requestBody: JSON.stringify({ pass: embedded, otp: `991823${CANARY}` }),
      responseJson: { password: embedded, pwd: 's3cr3t-a' },
    }),
  ])
  const out = sanitizeKernelInputSnapshot(input)
  const body = JSON.parse(out.facts[0]!.requestBody as string) as { pass: string; otp: string }
  const json = out.facts[0]!.responseJson as { password: string; pwd: string }
  const FP = 'kis-fp-(?:[0-9a-f]{16}|[g-v]{16})'
  assert.match(body.pass, new RegExp(`^${FP} ${CANARY} ${FP}$`))
  assert.match(body.otp, new RegExp(`^${FP}${CANARY}$`), 'a glued canary stays glued')
  assert.equal(json.password, body.pass, 'one value, one seal on either plane')
  assert.match(json.pwd, new RegExp(`^${FP}$`))
  for (const secret of ['s3cr3t-a', 'tail-b', '991823'])
    assert.equal(JSON.stringify(out.facts).includes(secret), false, secret)
  assert.deepEqual(sanitizeKernelInputSnapshot(out), out, 'idempotent')
})

const BOUNDARY = 'kovoKisBoundary'
const MULTIPART = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const part = (name: string, content: string, extra = ''): string =>
  `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"${extra}\r\n\r\n${content}\r\n`
const sanitizedRequest = (requestBody: string, requestHeaders: Record<string, string>): string => {
  const input = snapshot([fact({ exchangeId: 'x1', requestHeaders, requestBody })])
  const out = sanitizeKernelInputSnapshot(input)
  assert.deepEqual(sanitizeKernelInputSnapshot(out), out, 'idempotent')
  return out.facts[0]!.requestBody as string
}

test('multipart credential fields are sealed in place; every other byte is verbatim', () => {
  const file = `${part('file', '%PDF-1.4 bytes', '; filename="scan.pdf"')}--${BOUNDARY}--\r\n`
  const body = [
    part('title', CANARY),
    part('password', 'Secret9876'),
    part('otp', '991823'),
    part('meta', '{"api_key":"k-5521-abc","n":1}'),
  ].join('')
  const out = sanitizedRequest(body + file, MULTIPART)
  for (const secret of ['Secret9876', '991823', 'k-5521-abc'])
    assert.ok(!out.includes(secret), `leaked ${secret.slice(0, 3)}...`)
  const FP = /kis-fp-[0-9a-f]{16}/g
  assert.equal(out.match(FP)?.length, 3)
  const secrets = ['Secret9876', '991823', 'k-5521-abc'][Symbol.iterator]()
  assert.equal(
    out.replace(FP, () => secrets.next().value!),
    body + file,
  )
  // The form and JSON spellings of the same password seal alike.
  const form = sanitizedRequest('password=Secret9876', {})
  assert.ok(out.includes(form.slice('password='.length)))
})

test('a qualified credential name (`user.token`, `user[password]`) is sealed as its member on every body codec', () => {
  for (const name of ['user.token', 'user[password]', 'otp[]']) {
    const secret = 'Secret98qualified'
    const json = JSON.stringify({ note: CANARY, in: { [name]: secret } })
    const sealed = sanitizedRequest(json, { 'content-type': 'application/json' })
    const members = (JSON.parse(sealed) as { in: Record<string, string> }).in
    assert.match(members[name] ?? '', /^kis-fp-[0-9a-f]{16}$/, `json ${name}: ${sealed}`)
    const part = (value: string) =>
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n--${BOUNDARY}--\r\n`
    assert.equal(sanitizedRequest(part(secret), MULTIPART), part(members[name]!), name)
  }
  const plain = JSON.stringify({ 'token.kind': 'public', 'list[0]': 'a' })
  assert.equal(sanitizedRequest(plain, { 'content-type': 'application/json' }), plain)
})

test('a cut or unreadable multipart body never keeps a credential', () => {
  const cutInValue = `${part('title', CANARY)}${part('password', 'Secret9876')}`.slice(0, -4)
  const cutInHead = `${part('password', 'Secret9876')}--${BOUNDARY}\r\nContent-Dispo`
  const ambiguous = `${part('password', 'Secret9876', '; name="other"')}--${BOUNDARY}--\r\n`
  for (const body of [cutInValue, cutInHead, ambiguous])
    assert.ok(!sanitizedRequest(body, MULTIPART).includes('Secret98'), body.slice(-20))
  assert.ok(sanitizedRequest(cutInValue, MULTIPART).includes(CANARY))
})

test('short and malformed credential pairs of a URL are sealed under their names', () => {
  const input = snapshot([
    fact({
      exchangeId: 'x1',
      path: '/reset?otp=991823&pwd=hunter2-plain&page=2&pass=%zz-raw1',
      responseHeaders: { location: '/done?pwd=hunter2-plain#top' },
    }),
  ])
  const out = sanitizeKernelInputSnapshot(input)
  const FP = 'kis-fp-[0-9a-f]{16}'
  assert.match(
    out.facts[0]!.path,
    new RegExp(`^/reset\\?otp=${FP}&pwd=${FP}&page=2&pass=%${FP}$`),
    'a pair that did not decode live does not decode on replay',
  )
  assert.match(out.facts[0]!.responseHeaders!.location!, new RegExp(`^/done\\?pwd=${FP}#top$`))
  assert.deepEqual(sanitizeKernelInputSnapshot(out), out, 'idempotent')
})

test('a numeric credential seals alike in the raw and the parsed body; a counter stays a number', () => {
  const input = snapshot([
    fact({
      exchangeId: 'x1',
      responseBody: '{"password":90417733,"pass":5}',
      responseJson: { password: 90417733, pass: 5 },
    }),
  ])
  const out = sanitizeKernelInputSnapshot(input).facts[0]!
  assert.deepEqual(JSON.parse(out.responseBody!), out.responseJson)
  assert.ok(!JSON.stringify(out).includes('90417733'))
  assert.equal((out.responseJson as { pass: number }).pass, 5)
})

test('an older capsule sealed as `kis-fp:` is read as sealed, never sealed again', () => {
  const old = 'kis-fp:0011223344556677'
  const input = snapshot([
    fact({
      exchangeId: 'x1',
      requestHeaders: { authorization: old },
      responseBody: JSON.stringify({ token: old }),
      responseJson: { token: old },
    }),
  ])
  assert.deepEqual(sanitizeKernelInputSnapshot(input).facts, input.facts)
})

test('an opaque cookie and a schemeless key header hold no readable byte', () => {
  const input = snapshot([
    fact({
      exchangeId: 'x1',
      requestHeaders: { cookie: 'opaque-jar-77aa', 'x-api-key': 'left-half right-half' },
    }),
  ])
  const json = JSON.stringify(sanitizeKernelInputSnapshot(input))
  for (const secret of ['opaque-jar', 'left-half', 'right-half'])
    assert.ok(!json.includes(secret), secret)
})
