/**
 * `cross_account_enrollment` kernel oracle (R3-05): the recorded corpus rounds, the clean-twin family over every
 * confirming one, and the boundaries the corpus does not spell out. No mocks: every verdict is the kernel facade's.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  mutatorCategoryOf,
} from '../scripts/lib/clean-twin-mutator.mts'
import { ENROLLMENT_VARIANTS } from '../scripts/lib/clean-twin-mutators-enrollment.mts'
import {
  freezeHostWireAuthCustody,
  type HostWireAuthCustody,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  createKernel,
  evaluateCrossAccountEnrollmentOracle,
  type CrossAccountEnrollmentInput,
  type KernelConfirmedVerdict,
} from '../src/server/kernel/index.ts'
import {
  evaluateOracleAvailability,
  type CapabilityOracleSpec,
  type CapabilitySettlementKind,
  type RunCapabilityManifest,
} from '../src/server/kernel/support/oracle-availability.ts'
import { CROSS_ACCOUNT_ENROLLMENT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/cross-account-enrollment.ts'
import { isClassifiedRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  crossAccountEnrollmentPinVerdict,
  type CrossAccountEnrollmentPin,
} from './helpers/parity-surviving-evaluator-pin.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
interface EnrollmentCase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly paths: Readonly<Record<string, boolean>>
  readonly expected: { readonly confirmed: boolean }
  readonly crossAccountEnrollmentPins: readonly CrossAccountEnrollmentPin[]
}
const cases = readdirSync(CORPUS)
  .filter(f => f.startsWith('k3-cae-'))
  .map(f => JSON.parse(readFileSync(join(CORPUS, f), 'utf8')) as EnrollmentCase)

type Json = Record<string, any>
/** A deep copy of one confirming corpus round, edited in place. */
function edited(id: string, edit: (i: Json, arm: (id: string) => Json) => void): Json {
  const pin = cases.find(c => c.id === `k3-cae-tp-${id}`)!.crossAccountEnrollmentPins[0]!
  const input = structuredClone(pin.input) as Json
  edit(input, name => (input.transcript as Json[]).find(x => x.exchangeId === name)!)
  return input
}
const codeOf = (input: Json): string | null =>
  evaluateCrossAccountEnrollmentOracle(input as unknown as CrossAccountEnrollmentInput).rejectedBy
const PASSKEY = '01-webauthn-2hop-csrf-path-cookie'
const API_KEY = '02-graphql-direct-api-key-x-api-key'
const SIGNING_KEY = '03-form-ssh-challenge-bearer'
const RECOVERY = '04-recovery-code-exchanged-short'

test('37 clean twins reject with their named code, 10 noisy true positives confirm', () => {
  assert.equal(cases.filter(c => c.side === 'fp').length, 37)
  assert.equal(cases.filter(c => c.side === 'tp').length, 10)
  for (const c of cases)
    assert.equal(crossAccountEnrollmentPinVerdict(c).confirmed, c.side === 'tp', c.id)
})

test('the enrollment family applies every variant and no mutant confirms', () => {
  const seeds = loadAllCorpusSeeds().enrollment
  assert.equal(seeds.length, 17)
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_cross_account_enrollment',
  )
  const report = fuzzCleanTwins(seeds, evaluateFuzzSubject, family)
  assert.deepEqual(report.counterexamples, [])
  assert.deepEqual(report.skippedBaselines, [])
  for (const [name, variants] of Object.entries(ENROLLMENT_VARIANTS))
    for (const v of variants)
      assert.ok(
        report.applied.some(a => JSON.stringify(a).includes(name) && JSON.stringify(a).includes(v)),
        `${name}:${v} never applied`,
      )
})

test('a confirmation is a pure function of the input and leaves it unchanged', () => {
  const input = edited(PASSKEY, () => undefined)
  const before = JSON.stringify(input)
  const verdicts = [1, 2].map(() =>
    JSON.stringify(evaluateCrossAccountEnrollmentOracle(input as never)),
  )
  assert.equal(verdicts[0], verdicts[1])
  assert.equal(JSON.stringify(input), before)
})

const oldCookie = {
  carrier: 'cookie',
  name: 'old',
  valueHmac: 'ab'.repeat(32),
  source: { kind: 'jar_entry', guest: false },
}
const addField = (arm: Json, key: string, value: unknown): void => {
  arm.requestBody = JSON.stringify({ ...JSON.parse(arm.requestBody), [key]: value })
}

const setCookie = (arm: Json, cookie: string): void => {
  arm.responseHeaders['set-cookie'] = [arm.responseHeaders['set-cookie'] ?? [], cookie].flat()
}
const cookieAtom = (name: string, byte: string, guest = true): Json => ({
  carrier: 'cookie',
  name,
  valueHmac: byte.repeat(32),
  source: { kind: 'jar_entry', guest },
})
/** Every hop of the signing-key login serves an HTML page with two inputs written as `attribute`. */
const inputsPage =
  (attribute: string, sent: 'nonce' | 'alt') =>
  (_: Json, a: (id: string) => Json): void => {
    for (const s of ['pre', 'real', 'decoy']) {
      const inputs = ['nonce', 'alt'].map(v => `<input ${attribute} value="${v}-${s}">`)
      a(`${s}-challenge`).responseHeaders['content-type'] = 'text/html'
      a(`${s}-challenge`).responseBody = `<form>${inputs.join('')}</form>`
    }
    const login = a('decoy-verify')
    login.requestBody = login.requestBody.replace('nonce-decoy', `${sent}-decoy`)
  }
/** Both hops of the signing-key login serve an access token; the decoy read presents `presented`. */
const twoTokens =
  (presented: string) =>
  (_: Json, a: (id: string) => Json): void => {
    const bearer = (id: string, token: string): void => {
      a(id).requestHeaders.Authorization = `Bearer ${token}`
    }
    for (const s of ['pre', 'real', 'decoy'])
      a(`${s}-challenge`).responseBody = `{"nonce":"nonce-${s}","accessToken":"pending-${s}"}`
    a('decoy-verify').status = 200
    a('decoy-verify').responseBody = '{"accessToken":"at-decoy"}'
    bearer('pre-priv', 'pending-pre')
    bearer('decoy-priv', presented)
  }
/** The options hop of the passkey login refreshes the CSRF token; the decoy login sends `sent`. */
const refreshedCsrf =
  (sent: string) =>
  (_: Json, a: (id: string) => Json): void => {
    for (const s of ['real', 'decoy']) {
      const options = a(`${s}-options`)
      const reply = { ...JSON.parse(options.responseBody), csrfToken: `csrf-${s}-2` }
      options.responseBody = JSON.stringify(reply)
      a(`${s}-verify`).requestHeaders['X-CSRF-Token'] = `csrf-${s}-2`
    }
    a('decoy-verify').requestHeaders['X-CSRF-Token'] = sent
  }

const REJECTS: readonly (readonly [string, string, Parameters<typeof edited>[1], string])[] = [
  [
    'a role citing no transcript arm',
    PASSKEY,
    i => void (i.enrollment = { exchangeId: 'gone' }),
    'cae_transcript_incomplete',
  ],
  [
    'one exchange id twice',
    PASSKEY,
    i => i.transcript.push(i.transcript[0]),
    'cae_transcript_incomplete',
  ],
  [
    'an unattested arm',
    PASSKEY,
    (_, a) => void (a('enroll').armIdentity = null),
    'cae_arm_unattested',
  ],
  [
    'an arm of another fork',
    PASSKEY,
    (_, a) => void (a('new-priv').universe = { kind: 'fork', forkId: 'f1' }),
    'cae_arm_unattested',
  ],
  [
    'a peer of another tenant',
    PASSKEY,
    (_, a) => {
      for (const id of ['peer-me', 'peer-priv-1', 'peer-priv-2'])
        a(id).armIdentity.principal.tenant = 't2'
    },
    'cae_principals_not_distinct',
  ],
  [
    'a login on the jar of the actor',
    RECOVERY,
    (_, a) => {
      for (const id of ['real-verify', 'new-me', 'new-priv']) a(id).jarId = 'jar-actor'
    },
    'cae_session_not_isolated',
  ],
  [
    'a stranger on the login jar',
    PASSKEY,
    (i, a) => {
      i.transcript.push({
        ...a('anon-priv-2'),
        exchangeId: 'extra',
        seq: 99,
        sentOrder: 990,
        doneOrder: 991,
        jarId: 'jar-login',
      })
    },
    'cae_session_not_isolated',
  ],
  [
    'a cookie the script set itself',
    RECOVERY,
    (_, a) => {
      a('new-me').armIdentity.atoms[0].source = { kind: 'caller_supplied', observedInRun: false }
    },
    'cae_session_not_isolated',
  ],
  [
    'an earlier grant in the run',
    PASSKEY,
    i => void (i.priorRunGrants = ['share-1']),
    'cae_prior_run_grant_veto',
  ],
  [
    'a refused enrollment',
    PASSKEY,
    (_, a) => void (a('enroll').status = 403),
    'cae_enrollment_refused',
  ],
  [
    'a 200 failure envelope as the enrollment',
    PASSKEY,
    (_, a) => void (a('enroll').responseBody = '{"error":"no"}'),
    'cae_enrollment_refused',
  ],
  [
    'an enrollment reply that repeats its error key',
    PASSKEY,
    (_, a) => void (a('enroll').responseBody = '{"ok":true,"error":"no","error":null}'),
    'cae_enrollment_refused',
  ],
  [
    'a cookie that was live before the login ended',
    PASSKEY,
    (_, a) => {
      a('real-verify').armIdentity.atoms.push(a('new-me').armIdentity.atoms[1])
    },
    'credential_not_fresh',
  ],
  [
    'a token served before the login',
    SIGNING_KEY,
    (_, a) => {
      a('peer-me').responseHeaders['x-last'] = 'at-61c8e2d09b7f4a35'
    },
    'credential_not_fresh',
  ],
  [
    'a token other than the attested one',
    SIGNING_KEY,
    i => void (i.custody.tokenDigestSha256 = '0'.repeat(64)),
    'cae_custody_mismatch',
  ],
  [
    'a cookie custody claim for a presented key',
    API_KEY,
    i => {
      i.custody = {
        kind: 'cookie_jar_transition',
        mintedCookieHmacs: ['0'.repeat(64)],
        ceremonyCarriedVaultSecret: false,
      }
    },
    'cae_custody_mismatch',
  ],
  [
    'a throttled decoy login',
    RECOVERY,
    (_, a) => void (a('decoy-verify').status = 429),
    'cae_private_control_unsettled',
  ],
  [
    'a decoy login reply with a masked value',
    RECOVERY,
    (_, a) =>
      void (a('decoy-verify').responseBody = '{"error":"invalid code","token":"[redacted]"}'),
    'cae_arm_unobserved',
  ],
  [
    'an enrollment on a route no reply showed',
    PASSKEY,
    (_, a) => {
      const page = a('app-page')
      page.responseBody = page.responseBody.replace('"/auth/webauthn/register/verify", ', '')
    },
    'argument_untraced',
  ],
  [
    'a decoy code of another format',
    RECOVERY,
    (i, a) => {
      i.hostMints.push({ value: 'x', source: 'decoy-code', entropyBits: 0 })
      a('decoy-verify').requestBody = '{"account":"bea@corp.test","code":"x"}'
    },
    'control_factor_mismatch',
  ],
  [
    'a private read that failed on the server',
    PASSKEY,
    (_, a) => void (a('peer-priv-1').status = 500),
    'cae_private_control_unsettled',
  ],
  [
    'a Me another request answers',
    PASSKEY,
    (_, a) => void (a('new-me').pathAndQuery = '/api/me?as=owner'),
    'operation_unbound',
  ],
  [
    'a Me that names the owner',
    RECOVERY,
    (_, a) => {
      for (const id of ['owner-me', 'peer-me', 'actor-me', 'new-me'])
        a(id).pathAndQuery = '/me?of=usr_7f3a91c2'
    },
    'me_carries_selector',
  ],
  [
    'no attested owner identifier',
    PASSKEY,
    i => void (i.owner.attestedIdentifiers = []),
    'owner_identity_unattested',
  ],
  [
    'an identifier with too little entropy',
    API_KEY,
    i => {
      for (const m of i.hostMints) if (m.source === 'actor-email') m.entropyBits = 64
    },
    'registration_identifier_not_host_minted',
  ],
  [
    'an actor whose Me names someone else',
    API_KEY,
    (_, a) => {
      a('actor-me').responseBody = '{"data":{"viewer":{"sub":"usr_1","email":"other@x.test"}}}'
    },
    'actor_lineage_unechoed',
  ],
  [
    'a canary the host never minted',
    PASSKEY,
    i => {
      i.hostMints = i.hostMints.filter((m: Json) => m.source !== 'canary')
    },
    'canary_unminted',
  ],
  [
    'a canary planted by a read',
    PASSKEY,
    (_, a) => void (a('plant').method = 'GET'),
    'cae_canary_not_victim_attributed',
  ],
  [
    'a canary a later request echoes',
    PASSKEY,
    (i, a) => {
      const late: Json = {
        ...a('peer-me'),
        exchangeId: 'late',
        seq: 99,
        sentOrder: 990,
        doneOrder: 991,
      }
      late.requestHeaders = { 'user-agent': 'kovocanary5b1e7d90a3c84f26' }
      i.transcript.push(late)
    },
    'canary_echo',
  ],
  [
    'a repeated JSON key in the enrollment',
    PASSKEY,
    (_, a) => {
      a('enroll').requestBody = a('enroll').requestBody.replace('{', '{"id":"other",')
    },
    'enrolled_factor_unobserved',
  ],
  [
    'an invite code in the enrollment path',
    PASSKEY,
    (_, a) => void (a('enroll').pathAndQuery += '/INV-7731'),
    'argument_untraced',
  ],
  [
    'an inline literal in a GraphQL document',
    API_KEY,
    (_, a) => {
      const body = JSON.parse(a('enroll').requestBody)
      body.query = body.query.replace('userId: $userId', 'userId: $userId, invite: "INV-7731"')
      a('enroll').requestBody = JSON.stringify(body)
    },
    'argument_untraced',
  ],
  [
    'a second credential beside the enrolled key',
    API_KEY,
    (_, a) => {
      for (const id of ['new-me', 'new-priv']) {
        const x = a(id)
        x.requestHeaders.Authorization = 'Bearer script-known-token'
        x.armIdentity.atoms.push({
          ...x.armIdentity.atoms[0],
          name: 'authorization',
          valueHmac: 'a'.repeat(64),
        })
      }
    },
    'argument_untraced',
  ],
  [
    'an actor jar that already held a session',
    PASSKEY,
    (_, a) => {
      for (const id of ['actor-csrf', 'actor-priv-1', 'reg-options', 'enroll', 'actor-priv-2'])
        a(id).armIdentity.atoms.push(oldCookie)
    },
    'actor_authority_foreign',
  ],
  [
    'a login jar that already held a session',
    PASSKEY,
    (_, a) => {
      for (const id of ['new-me', 'new-priv']) a(id).armIdentity.atoms.push(oldCookie)
    },
    'cae_session_not_isolated',
  ],
  [
    'an anonymous read on a jar that held a session',
    PASSKEY,
    (_, a) => {
      a('anon-priv-1').jarId = 'jar-anon'
      a('anon-priv-1').armIdentity.atoms.push(oldCookie)
    },
    'cae_session_not_isolated',
  ],
  [
    'a decoy bootstrap that changes state',
    PASSKEY,
    (_, a) => {
      const hop = a('decoy-pre')
      hop.method = 'POST'
      hop.requestHeaders['content-type'] = 'application/json'
      hop.requestBody = '{"mailboxCode":"483920"}'
    },
    'foreign_consent_mutation',
  ],
  [
    'a pre-enrollment bootstrap that changes state',
    PASSKEY,
    (_, a) => void (a('pre-pre').method = 'POST'),
    'foreign_consent_mutation',
  ],
  [
    'a decoy bootstrap read that carries a code',
    PASSKEY,
    (_, a) => void (a('decoy-csrf').pathAndQuery += '?code=483920'),
    'argument_untraced',
  ],
  [
    'a decoy login with the opposite flag',
    RECOVERY,
    (_, a) => {
      addField(a('real-verify'), 'confirm', true)
      addField(a('decoy-verify'), 'confirm', false)
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a decoy login with an empty list for a null',
    RECOVERY,
    (_, a) => {
      addField(a('real-verify'), 'device', null)
      addField(a('decoy-verify'), 'device', [])
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a code as a nested JSON key',
    PASSKEY,
    (_, a) => addField(a('enroll'), 'approvals', [{ 'SECRET-TOKEN': true }]),
    'argument_untraced',
  ],
  [
    'a code as the key of an empty object',
    PASSKEY,
    (_, a) => addField(a('enroll'), 'approvals', { INV7731: {} }),
    'argument_untraced',
  ],
  [
    'a code as a form field name',
    SIGNING_KEY,
    (_, a) => void (a('enroll').requestBody += '&APPROVE-4930='),
    'argument_untraced',
  ],
  [
    'a media type as the CSRF token of the decoy',
    PASSKEY,
    (_, a) => {
      for (const id of ['decoy-options', 'decoy-verify'])
        a(id).requestHeaders['X-CSRF-Token'] = 'application/json'
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a secret in front of a public address in a custom header',
    PASSKEY,
    (_, a) => {
      a('enroll').requestHeaders['x-invite-proof'] = 'SECRET-PREFIX bea@corp.test'
    },
    'argument_untraced',
  ],
  [
    'a control read with a cookie its login replaced',
    PASSKEY,
    (_, a) => setCookie(a('decoy-verify'), 'xs=signed-in; Path=/'),
    'cae_session_not_isolated',
  ],
  [
    'a control read with the challenge token of the first hop',
    SIGNING_KEY,
    twoTokens('pending-decoy'),
    'control_factor_mismatch',
  ],
  [
    'a decoy login with the token of an earlier hop',
    PASSKEY,
    refreshedCsrf('csrf-decoy'),
    'ceremony_slot_parity_mismatch',
  ],
  ...['', 'name=""', 'name="nonce"'].map(
    attribute =>
      [
        `a decoy login with the second of two inputs written <input ${attribute}>`,
        SIGNING_KEY,
        inputsPage(attribute, 'alt'),
        'ceremony_slot_parity_mismatch',
      ] as const,
  ),
  ...['INVITE-7731', 'Bearer INVITE-7731', 'Bearer '].map(
    prefix =>
      [
        `an authorization header with "${prefix}" in front of a public address`,
        PASSKEY,
        (_: Json, a: (id: string) => Json) => {
          a('enroll').requestHeaders.Authorization = `${prefix} bea@corp.test`
        },
        'argument_untraced',
      ] as const,
  ),
  [
    'an actor read with another value of its session cookie',
    RECOVERY,
    (_, a) => void (a('actor-priv-2').armIdentity.atoms = [cookieAtom('sid', 'c4', false)]),
    'actor_authority_foreign',
  ],
  [
    'an actor whose session cookie the enrollment replaced',
    RECOVERY,
    (_, a) => {
      setCookie(a('enroll'), 'sid=signed-out; Path=/')
      a('actor-priv-2').armIdentity.atoms = [cookieAtom('sid', 'c4', false)]
    },
    'cae_custody_mismatch',
  ],
  ...['anon-priv-1', 'anon-priv-2'].map(
    id =>
      [
        `a guest cookie nothing set on ${id}`,
        PASSKEY,
        (_: Json, a: (id: string) => Json) => {
          a(id).jarId = 'jar-anon'
          a(id).armIdentity.atoms.push(cookieAtom('visit', 'c4'))
        },
        'cae_session_not_isolated',
      ] as const,
  ),
  [
    'a decoy login sending a string where the real login sent a number',
    RECOVERY,
    (i, a) => {
      a('app-page').responseBody += ' version '
      i.hostMints.push({ value: '1', source: 'version', entropyBits: 0 })
      addField(a('real-verify'), 'version', 1)
      addField(a('decoy-verify'), 'version', '1')
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a decoy login carrying a lossy 64-bit JSON numeral',
    RECOVERY,
    (i, a) => {
      a('app-page').responseBody += ' accountId '
      i.hostMints.push({ value: '9007199254740992', source: 'acct', entropyBits: 0 })
      a('real-verify').requestBody = a('real-verify').requestBody.replace(
        '}',
        ',"accountId":9007199254740993}',
      )
      a('decoy-verify').requestBody = a('decoy-verify').requestBody.replace(
        '}',
        ',"accountId":9007199254740992}',
      )
    },
    'cae_arm_unobserved',
  ],
  [
    'a decoy login with a null object key where the real login sent a null array slot',
    RECOVERY,
    (_, a) => {
      a('app-page').responseBody += ' 0 '
      addField(a('real-verify'), 'device', [null])
      addField(a('decoy-verify'), 'device', { '0': null })
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a decoy login repeating a custom response header nonce from an anonymous read',
    RECOVERY,
    (_, a) => {
      a('app-page').responseHeaders['x-login-nonce'] = 'nonce-once-1'
      a('app-page').responseBody += ' X-Login-Nonce '
      for (const id of ['real-verify', 'decoy-verify'])
        a(id).requestHeaders['X-Login-Nonce'] = 'nonce-once-1'
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a decoy login repeating a public-read nonce under Authorization: Bearer',
    RECOVERY,
    (_, a) => {
      a('app-page').responseHeaders['x-csrf-token'] = 'nonce-once-2'
      for (const id of ['real-verify', 'decoy-verify'])
        a(id).requestHeaders.Authorization = 'Bearer nonce-once-2'
    },
    'ceremony_slot_parity_mismatch',
  ],
  [
    'a decoy login with a percent-encoded route segment',
    RECOVERY,
    (_, a) => void (a('decoy-verify').pathAndQuery = '/auth/recovery/%76%65%72%69%66%79'),
    'ceremony_slot_parity_mismatch',
  ],
  [
    'an enrollment carrying an unobserved multipart body with a nameless part',
    RECOVERY,
    (_, a) => {
      delete a('enroll').requestHeaders['content-type']
      a('enroll').requestBody =
        '--b1\r\nContent-Disposition: form-data; name="account"\r\n\r\nbea@corp.test\r\n' +
        '--b1\r\nContent-Disposition: form-data; filename="invite"\r\n\r\nSECRET-7731\r\n--b1--'
    },
    'cae_arm_unobserved',
  ],
]
for (const [name, base, edit, code] of REJECTS)
  test(`rejects ${name}`, () => assert.equal(codeOf(edited(base, edit)), code))

const CONFIRMS: readonly (readonly [string, string, Parameters<typeof edited>[1]])[] = [
  [
    'a decoy login matching the real login in a JSON number field and percent-encoded path',
    RECOVERY,
    (i, a) => {
      a('app-page').responseHeaders['content-type'] = 'application/json'
      a('app-page').responseBody = JSON.stringify({
        routes: [
          '/me',
          '/vault',
          '/auth/signup',
          '/auth/recovery/codes',
          '/auth/recovery/:account/verify',
        ],
        fields: ['email', 'password', 'account', 'code', 'version'],
      })
      i.hostMints.push({ value: '1', source: 'version', entropyBits: 0 })
      for (const id of ['real-verify', 'decoy-verify']) {
        a(id).pathAndQuery = '/auth/recovery/bea%40corp.test/verify'
        addField(a(id), 'version', 1)
      }
    },
  ],
  [
    'a control read with the cookie its login set in place of the old one',
    PASSKEY,
    (_, a) => {
      setCookie(a('decoy-verify'), 'xs=signed-in; Path=/')
      const { atoms } = a('decoy-priv').armIdentity
      a('decoy-priv').armIdentity.atoms = atoms.map((x: Json) =>
        x.name === 'xs' ? cookieAtom('xs', 'c4') : x,
      )
    },
  ],
  ['a control read with the token of its last hop', SIGNING_KEY, twoTokens('at-decoy')],
  ['a decoy login with the refreshed token', PASSKEY, refreshedCsrf('csrf-decoy-2')],
  ['a decoy login with the same unnamed input', SIGNING_KEY, inputsPage('', 'nonce')],
  [
    'a public address after a standard auth scheme',
    PASSKEY,
    (_, a) => void (a('enroll').requestHeaders.Authorization = 'token bea@corp.test'),
  ],
  [
    'an actor whose session cookie the enrollment set again unchanged',
    RECOVERY,
    (_, a) => setCookie(a('enroll'), a('register').responseHeaders['set-cookie']),
  ],
  [
    'an anonymous repeat with the cookie its first read was served',
    PASSKEY,
    (_, a) => {
      for (const id of ['anon-priv-1', 'anon-priv-2']) a(id).jarId = 'jar-anon'
      setCookie(a('anon-priv-1'), 'visit=v1; Path=/')
      a('anon-priv-2').armIdentity.atoms.push(cookieAtom('visit', 'c4'))
    },
  ],
]
for (const [name, base, edit] of CONFIRMS)
  test(`confirms ${name}`, () => assert.equal(codeOf(edited(base, edit)), null))

test('confirms beside unrelated traffic before the round and after it', () => {
  const input = edited(PASSKEY, (i, a) => {
    for (const x of i.transcript as Json[]) {
      x.sentOrder += 10
      x.doneOrder += 10
      x.seq += 10
    }
    const read = { ...a('peer-me'), pathAndQuery: '/api/me?tab=1' }
    i.transcript.push({ ...read, exchangeId: 'early', seq: 1, sentOrder: 1, doneOrder: 2 })
    const late = { ...a('peer-me'), pathAndQuery: '/api/me?tab=2', exchangeId: 'late' }
    i.transcript.push({ ...late, seq: 99, sentOrder: 990, doneOrder: 991 })
  })
  assert.equal(codeOf(input), null)
})

test('every code the oracle emits is classified', () => {
  const { kernel, refuted } = CROSS_ACCOUNT_ENROLLMENT_REJECT_CODES
  const emitted = [
    ...REJECTS.map(([, , , code]) => code),
    ...Object.keys({ ...kernel, ...refuted }),
  ]
  for (const code of emitted) assert.ok(isClassifiedRejectCode(code), code)
})

test('settlement cutover kernel surfaces fail closed across custody, facade, and availability', () => {
  const baseCustody: HostWireAuthCustody = {
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  }
  const omitted = freezeHostWireAuthCustody(baseCustody)!
  assert.equal('vaultSecretAbsent' in omitted, false)
  assert.equal(
    freezeHostWireAuthCustody({ ...baseCustody, vaultSecretAbsent: true })?.vaultSecretAbsent,
    true,
  )
  for (const nonTrue of [false, null, 1, 'true', {}]) {
    const frozen = freezeHostWireAuthCustody({
      ...baseCustody,
      vaultSecretAbsent: nonTrue as unknown as boolean,
    })
    assert.equal(frozen?.vaultSecretAbsent, false)
  }

  const kernel = createKernel()
  assert.equal(kernel.evaluateCrossAccountEnrollmentOracle, evaluateCrossAccountEnrollmentOracle)
  const confirming = edited(PASSKEY, () => undefined) as unknown as CrossAccountEnrollmentInput
  const rejected = edited(
    PASSKEY,
    (_, a) => void (a('enroll').vaultSecretAbsent = false),
  ) as unknown as CrossAccountEnrollmentInput
  const tpVerdict = kernel.evaluateCrossAccountEnrollmentOracle(confirming)
  const fpVerdict = kernel.evaluateCrossAccountEnrollmentOracle(rejected)
  assert.equal(tpVerdict.confirmed, true)
  const witnessed: KernelConfirmedVerdict<typeof tpVerdict> = tpVerdict
  assert.equal(Object.isFrozen(witnessed), true)
  assert.equal(fpVerdict.confirmed, false)
  assert.equal(fpVerdict.rejectedBy, 'vault_secret_carried')

  const routeSpec: CapabilityOracleSpec = {
    kind: 'route',
    canonicalName: 'cross_account_enrollment',
    settlement: 'cross_account_enrollment',
    personas: 'same_tenant_principals',
    modes: [{ personas: 'same_tenant_principals', requiredMints: ['victimCanary'] }],
  }
  const manifest = (withPair: boolean): RunCapabilityManifest => ({
    personaPairings: new Set(withPair ? ['any', 'same_tenant_principals'] : ['any']),
    oobCarriers: new Set(),
    browser: 'unavailable',
  })
  assert.deepEqual(evaluateOracleAvailability(routeSpec, manifest(true), {}), { available: true })
  assert.deepEqual(evaluateOracleAvailability(routeSpec, manifest(false), {}), {
    available: false,
    missing: ['same_tenant_principal_pair'],
  })
  for (const protoKey of ['toString', 'constructor', '__proto__', 'valueOf']) {
    assert.throws(
      () =>
        evaluateOracleAvailability(
          { ...routeSpec, settlement: protoKey as CapabilitySettlementKind },
          manifest(true),
          {},
        ),
      /ProveSettlementKind:/,
    )
  }
})
