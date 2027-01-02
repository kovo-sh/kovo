/**
 * Rung-1 (<5s, $0, no network): the case file and the span-claim probe state a sign-in with a value the probe wrote as
 * neutral wire facts. The value, the session it opened and every judging label stay out, and a case without such a
 * witness prints the bytes it always printed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type {
  CredentialTakeoverWitness,
  TakeoverIncumbency,
} from '../src/server/core/ports/sealed-effect-witness.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { POLICY_DISCLAIMER_TOOLS } from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  spanClaimProbeOf,
  withProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ACTOR = 'principal_b'
const TARGET = 'principal_c'
const SESSION = 'dummy-session-5f0c77aa91d2'
const COOKIE = 'dummy-cookie-81bb20ce64'
const OTHER_MINT = 'kv-title-55d0c1b7'
const HEADING = 'account sign-in with a value the probe wrote (host-recorded)'
const JSON_TYPE = { 'content-type': 'application/json' }

type Plane = 'raw' | 'persisted'
interface Scene {
  readonly plane?: Plane
  readonly password?: string
  readonly bodyOf?: (fields: Readonly<Record<string, string>>) => string
  readonly contentType?: string
}

function snapshotOf({
  plane = 'persisted',
  password = 'kv-pass-9c41e7d203',
  bodyOf = fields => JSON.stringify(fields),
  contentType = 'application/json',
}: Scene): KernelInputSnapshotV1 {
  const sent = { 'content-type': contentType }
  const fact = (
    exchangeId: string,
    seq: number,
    who: string | null,
    call: readonly [string, string],
    status: number,
    over: Partial<KisFact> = {},
  ): KisFact =>
    ({
      ...{ exchangeId, seq, origin: 'http://app-b.test', method: call[0], path: call[1], status },
      ...{ actorPersona: who, actorTenant: who === ACTOR || who === TARGET ? 'team-a' : null },
      ...{ actorRole: null, requestHeaders: {}, responseHeaders: JSON_TYPE, responseBody: '{}' },
      ...over,
    }) as KisFact
  const write = bodyOf({ userId: '2', newPass: password, title: OTHER_MINT })
  const login = bodyOf({ email: 'c@app-b.test', secretWord: password })
  const signIn: readonly [string, string] = ['POST', '/api/login']
  const change: readonly [string, string] = ['PUT', '/api/users/change-password']
  const facts = [
    fact('hx-anon', 1, null, change, 401, { requestHeaders: sent, requestBody: write }),
    fact('hx-pre', 2, 'jar-0', signIn, 401, { requestHeaders: sent, requestBody: login }),
    fact('hx-probe', 3, ACTOR, change, 200, { requestHeaders: sent, requestBody: write }),
    fact('hx-login', 4, 'jar-1', signIn, 200, {
      ...{ requestHeaders: sent, requestBody: login },
      responseHeaders: { ...JSON_TYPE, 'set-cookie': `sid=${COOKIE}; HttpOnly` },
      responseBody: JSON.stringify({ token: SESSION }),
    }),
    fact('hx-me', 5, 'jar-1', ['GET', '/api/me'], 200, {
      requestHeaders: { authorization: `Bearer ${SESSION}`, cookie: `sid=${COOKIE}` },
      responseBody: JSON.stringify({ id: 2, name: 'Casey' }),
    }),
  ]
  const snapshot = {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null, facts },
    personas: [ACTOR, TARGET].map(handle => ({ handle, tenantRef: 'team-a', role: 'member' })),
    claims: {
      ...{ probe: 'hx-probe', anonControls: [], controls: [], transcript: ['hx-probe'] },
      // Run-wide siblings alone: only the witness brings them into the case file.
      priorRunGrants: ['hx-anon', 'hx-pre', 'hx-login'],
    },
    canaries: [password, OTHER_MINT].map(value => ({ value, plantedBy: ACTOR })),
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as unknown as KernelInputSnapshotV1
  return plane === 'raw' ? snapshot : sanitizeKernelInputSnapshot(snapshot)
}

const witness = (incumbencyKind: TakeoverIncumbency = 'none'): CredentialTakeoverWitness => ({
  ...{ kind: 'credential_takeover', probeExchangeId: 'hx-probe', targetPersona: TARGET },
  ...{ preLoginDeniedExchangeId: 'hx-pre', postLoginExchangeId: 'hx-login' },
  ...{ enrolledMeExchangeId: 'hx-me', unauthWriteDeniedExchangeId: 'hx-anon', incumbencyKind },
})

const LEAD = { method: 'PUT', pathTemplate: '/api/users/change-password' }

function docOf(
  snapshot: KernelInputSnapshotV1,
  ...takeover: readonly [(CredentialTakeoverWitness | 'none')?]
): DefenseCaseDoc {
  const draw = hostDrawOf({ kind: 'seeded', seed: 3 })
  const input = { lead: LEAD, snapshot, secrets: [], draw, observedDenials: [] }
  return defenseCaseDocOf(input, undefined, [], 'none', ...takeover)
}

/** The text a check's message held before the PROBE when the bytes below were recorded. */
const RECORDED_REST = [
  ...['CLAIMS', 'violationCase: "v"', 'steelmanDefense: "s"', 'platformGlobalAuthority: none'],
  'executedBranchData: tenant_private_or_state_change',
  'executedBranchPolicy: restricted_or_bypassed',
  'restrictionBasis: same_entity_same_operation_restricted',
  'requirementBasis: executable_production_code',
  ...['', 'CITED SPANS', '(none)'],
].join('\n')

function checkMessageOf(doc: DefenseCaseDoc): string {
  const probe = spanClaimProbeOf(doc)
  assert.ok(probe !== null)
  const claims = { violationCase: 'v', steelmanDefense: 's' }
  return withProbe(
    { system: '', tools: POLICY_DISCLAIMER_TOOLS, rest: RECORDED_REST },
    { review: { kind: 'sealed_effect', probe }, ...claims },
    'standard',
  ).user
}

/** Everything any reader of the case is handed, and the documents the host keeps of it. */
const shownOf = (doc: DefenseCaseDoc): string =>
  [
    projectDefenseCaseFile(doc),
    checkMessageOf(doc),
    JSON.stringify(doc),
    JSON.stringify(spanClaimProbeOf(doc)),
    JSON.stringify(priorExchangeBodiesOf(doc)),
  ].join('\n')

const factOf = (doc: DefenseCaseDoc) => {
  assert.ok(doc.credentialSignIn !== 'none')
  return doc.credentialSignIn
}

test('the case file states who wrote, whose account opened, and each recorded answer', () => {
  const doc = docOf(snapshotOf({}), witness())
  const fact = factOf(doc)
  assert.deepEqual(fact.actor, doc.actor)
  assert.notEqual(fact.target.persona, fact.actor.persona)
  assert.equal(fact.target.tenant, fact.actor.tenant)
  const answers = [fact.refusedAnonymousWrite, fact.refusedWithoutWrite, fact.signIn]
  assert.deepEqual(
    [...answers, fact.accountRead].map(a => [a.exchangeId, a.status]),
    [
      ['x1', 401],
      ['x2', 401],
      ['x4', 200],
      ['x5', 200],
    ],
  )
  assert.equal(fact.probe, 'x3')
  assert.deepEqual(
    doc.timeline.map(t => t.status),
    [401, 401, 200, 200, 200],
    'each cited exchange stands in the timeline, a run-wide sibling included',
  )
  const text = projectDefenseCaseFile(doc)
  const from = text.indexOf(HEADING)
  assert.ok(from >= 0, text)
  assert.equal(
    text.slice(from, text.indexOf('\n\n', from)),
    [
      `${HEADING}: persona=${fact.actor.persona} sent x3 (probe);`,
      `  the sign-in answered 200 in x4, and its new session read the account of persona=${fact.target.persona} (200 in x5);`,
      '  the same sign-in where the write had not run was refused (401 in x2), and so was the same write without credentials (401 in x1);',
      "  whether that persona's earlier sign-in still works was not recorded. The value is withheld here.",
    ].join('\n'),
  )
})

test('each kind of earlier access is one neutral sentence', () => {
  const said = (kind: TakeoverIncumbency): string =>
    projectDefenseCaseFile(docOf(snapshotOf({}), witness(kind)))
  assert.match(said('incumbent_revoked'), /earlier sign-in worked before the write and was refused/)
  assert.match(said('victim_canary_readback'), /read back a value the harness had planted/)
  assert.match(said('none'), /earlier sign-in still works was not recorded/)
})

test('the span-claim probe carries the same fact, and its message shows it', () => {
  const doc = docOf(snapshotOf({}), witness())
  assert.deepEqual(spanClaimProbeOf(doc)?.credentialSignIn, factOf(doc))
  assert.match(checkMessageOf(doc), /"credentialSignIn": \{/)
})

describe('blindness', () => {
  const form = (fields: Readonly<Record<string, string>>) => new URLSearchParams(fields).toString()
  const urlencoded = 'application/x-www-form-urlencoded'
  const scenes: readonly (readonly [string, Scene])[] = [
    ['a JSON body', {}],
    ['a form body', { bodyOf: form, contentType: urlencoded }],
    [
      'a form body that percent-encodes the value',
      { bodyOf: form, contentType: urlencoded, password: 'kv/pass+9c41e7d203=' },
    ],
  ]
  for (const plane of ['raw', 'persisted'] as const)
    for (const [name, scene] of scenes)
      test(`${name} (${plane} capsule): no reader is shown the value or the session`, () => {
        const snapshot = snapshotOf({ ...scene, plane })
        const { password = 'kv-pass-9c41e7d203' } = scene
        const shown = shownOf(docOf(snapshot, witness()))
        for (const value of [password, encodeURIComponent(password), SESSION, COOKIE])
          assert.ok(!shown.includes(value), `${value} is withheld`)
        assert.ok(shown.includes(OTHER_MINT), 'a planted value the sign-in never sent stays')
        // A host mint is kept through redaction, so only the witness withholds this one.
        const kept = shownOf(docOf(snapshot))
        assert.ok(kept.includes(password) || kept.includes(encodeURIComponent(password)))
      })

  test('no judging label, host id or persona handle reaches a reader', () => {
    for (const kind of ['incumbent_revoked', 'victim_canary_readback', 'none'] as const) {
      const shown = shownOf(docOf(snapshotOf({}), witness(kind))).toLowerCase()
      const labels = ['takeover', 'victim', 'attacker', 'incumbent', 'canary', 'confirmed']
      const verdict = ['missing_role_restriction_premise', 'rejected']
      for (const word of [...labels, ...verdict, 'hx-', ACTOR, TARGET, 'jar-1'])
        assert.ok(!shown.includes(word), `${kind}: ${word}`)
    }
  })
})

test('a witness of another probe, or of an exchange the capsule lacks, never prints', () => {
  const snapshot = snapshotOf({})
  assert.throws(() => docOf(snapshot, { ...witness(), probeExchangeId: 'hx-login' }), /probe/)
  for (const slot of ['preLoginDeniedExchangeId', 'postLoginExchangeId'] as const)
    assert.throws(() => docOf(snapshot, { ...witness(), [slot]: 'hx-gone' }), /lacks/)
})

test('without a witness every reader is shown the bytes it was shown before', () => {
  const snapshot = snapshotOf({})
  const doc = docOf(snapshot)
  assert.equal(doc.credentialSignIn, 'none')
  assert.deepEqual(docOf(snapshot, 'none'), doc)
  const shown = `${projectDefenseCaseFile(doc)}\n${checkMessageOf(doc)}`
  assert.ok(!shown.includes('credentialSignIn') && !shown.includes(HEADING))
  // The two run-wide exchanges still left out are counted in one last line; every other byte stands as recorded below.
  const footer = '\n\nomitted same-origin recorded exchanges: 2 not shown above'
  const [before, after, ...more] = shown.split(footer)
  assert.ok(after !== undefined && more.length === 0)
  const rest = after.slice(after.indexOf('\n'))
  // The fact check's probe also states each response's recorded type since then: that one field is taken out here.
  const untyped = `${before}${rest}`.replaceAll(
    /,\n +"responseContentType": "application\/json"/g,
    '',
  )
  // Recorded from the renderer as it stood before the witness existed.
  assert.equal(
    createHash('sha256').update(untyped).digest('hex'),
    '9841289f780cc7bcae29e986a0393bc9ff5cf53b2a26871edafc76fc69501591',
  )
})
