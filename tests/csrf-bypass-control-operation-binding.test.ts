/**
 * `csrf_bypass` control/operation binding on single-endpoint transports (@kernel).
 *
 * The unauth control only proves "this route needs a session" for the operation it actually ran. On `/graphql`
 * every operation shares origin + method + path, so a control running auth-required mutation A must not vouch for
 * a cross-origin probe running publicly callable mutation B. The clean twin (all arms run the same operation)
 * must keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  evaluateCsrfBypass,
  type CsrfBypassInput,
  type ProtocolExchange,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const CROSS = 'https://evil.example.net'
const CANARY = 'kovo-csrf-canary-4b8e1d7a92'
const GQL = '/graphql'

const AUTH_MUTATION = 'mutation UpdateBio($bio: String!) { updateBio(bio: $bio) { ok } }'
const PUBLIC_MUTATION =
  'mutation SubmitFeedback($text: String!) { submitFeedback(text: $text) { ok } }'
const READ_QUERY = '/graphql?query=%7Bfeed%7Btext%7D%7D'

const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: Partial<ProtocolExchange>,
): ProtocolReadArm => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  requestHeaders: {},
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})

const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }

function gqlCsrf(controlQuery: string, probeQuery: string): CsrfBypassInput {
  return {
    canary: CANARY,
    validCsrfControl: ex('gql-valid', 1, 'POST', GQL, 200, {
      ...victim,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      requestJson: { query: controlQuery, variables: { bio: 'ctrl', text: 'ctrl' } },
      responseJson: { data: { ok: true } },
    }),
    unauthControl: ex('gql-unauth', 2, 'POST', GQL, 401, {
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestJson: { query: controlQuery, variables: { bio: 'anon', text: 'anon' } },
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('gql-before', 3, 'GET', READ_QUERY, 200, {
      principalId: 'victim',
      responseJson: { data: { feed: [{ text: 'ctrl' }] } },
    }),
    crossOriginProbe: ex('gql-probe', 4, 'POST', GQL, 200, {
      ...victim,
      credentialCarrier: 'cookie',
      csrfToken: 'missing',
      requestOrigin: CROSS,
      requestJson: { query: probeQuery, variables: { bio: CANARY, text: CANARY } },
      responseJson: { data: { ok: true } },
      // EXP-UNIVERSAL-S8: a CORS simple (`text/plain`) cross-site POST riding a SameSite=None session cookie.
      requestHeaders: {
        origin: CROSS,
        'sec-fetch-site': 'cross-site',
        'content-type': 'text/plain',
      },
    } as Partial<ProtocolExchange>),
    afterReadback: ex('gql-after', 5, 'GET', READ_QUERY, 200, {
      principalId: 'victim',
      responseJson: { data: { feed: [{ text: 'ctrl' }, { text: CANARY }] } },
    }),
    transcript: [],
    sessionCookieSameSite: 'None',
  }
}

const opKey = (a: ProtocolExchange) =>
  decodeProtocolRequest({
    origin: a.origin,
    method: a.method,
    path: a.pathAndQuery,
    headers: {},
    body: a.requestJson,
  }).operationKey

describe('csrf_bypass control-operation binding (@kernel)', () => {
  it('clean twin: controls and probe run the same auth-required mutation -> confirms', () => {
    const v = evaluateCsrfBypass(gqlCsrf(AUTH_MUTATION, AUTH_MUTATION))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('fixture sanity: control and probe decode to distinct GraphQL operations on one path', () => {
    const i = gqlCsrf(AUTH_MUTATION, PUBLIC_MUTATION)
    assert.notEqual(opKey(i.unauthControl!), opKey(i.crossOriginProbe!))
    assert.equal(opKey(i.validCsrfControl!), opKey(i.unauthControl!))
  })

  it('FP: unauth control denied for mutation A must not vouch for a probe running public mutation B', () => {
    const v = evaluateCsrfBypass(gqlCsrf(AUTH_MUTATION, PUBLIC_MUTATION))
    assert.equal(
      v.confirmed,
      false,
      'csrf_bypass confirmed although the unauth control never exercised the probed operation',
    )
  })
})
