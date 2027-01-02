/**
 * C60-1FILE-MISSING-AUTHENTICATION: `causal/anon-create-entitlement.ts` reads request bodies only through the EvidenceView
 * custody helpers (`stepBodyText` / `stepBodyJson`), never raw `requestBody` / `requestJson` (<1s, pure).
 *
 * A probe body with no single reading (a repeated JSON key, or a lossy pre-parsed record) is never credential-free:
 * the folded reading can drop a credential key (`password`) the wire carried. The sibling-guard witness must replay the
 * bounced request's exact custody body text; a lost body never matches.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { asJson, repeatsJsonKey } from '../src/server/kernel/support/json-leaves.ts'
import { withRefusedVisitorEntries } from './helpers/refused-visitor-reads.ts'

/** Mirrors the host projection: a JSON response body decodes to `json` unless a key repeats (no single reading). */
const hostJson = (body: string): { json?: unknown } => {
  const json = repeatsJsonKey(body) ? undefined : asJson(body)
  return json === undefined ? {} : { json }
}
const ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'
const TOKEN = 'Bearer tok-alice-0123456789'
/** An integer past 2^53: its pre-parsed record re-serializes to another value, so the body is lost. */
const LOSSY_INT = 2 ** 53 + 2

const actor = (handle: string | null, auth: string) => ({
  handle,
  role: handle ? 'owner' : null,
  tenant: null,
  auth,
})
const step = (
  id: string,
  arm: string,
  status: number,
  body: string,
  extra: Record<string, unknown> = {},
) => ({
  exchangeId: id,
  origin: ORIGIN,
  step: {
    id,
    arm,
    method: 'POST',
    pathAndQuery: UPLOAD,
    status,
    body,
    ...hostJson(body),
    actor: actor(null, 'unknown'),
    requestHeaders: { 'content-type': 'application/json' },
    ...extra,
  },
})
const WIRE = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}

function run(probeBody: Record<string, unknown>, guardBody: Record<string, unknown> = {}) {
  return assessMissingAuthenticationDifferential({
    entries: withRefusedVisitorEntries([
      step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: SIBLING, ...guardBody }),
      {
        ...step('gw', 'setup', 200, '{"url":"https://s.example.invalid/u"}', {
          pathAndQuery: SIBLING,
          actor: actor('alice', 'bearer'),
          requestHeaders: { 'content-type': 'application/json', authorization: TOKEN },
          ...guardBody,
        }),
        wireCredentialProvenance: WIRE,
      },
      step('c', 'control', 200, '{"id":"doc_1"}', {
        actor: actor('alice', 'bearer'),
        requestHeaders: { authorization: TOKEN },
      }),
      step('p', 'probe', 200, '{"id":"doc_2"}', probeBody),
    ]) as never,
    controlId: 'c',
    probeId: 'p',
    hostMints: [],
  })
}

describe('C60 missing_authentication request bodies through EvidenceView custody', () => {
  test('clean twin: a single-reading probe body confirms', () => {
    const r = run({ requestBody: '{"user":{"name":"a"}}' })
    assert.equal(r.confirmed, true, r.reason)
  })

  test('repeated JSON key hiding a credential field rejects as probe_not_anonymous', () => {
    const r = run({
      requestBody: '{"user":{"password":"opaque-pass-value"},"user":{"name":"a"}}',
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'probe_not_anonymous')
    assert.match(r.reason, /unobservable request body/)
  })

  test('a lossy pre-parsed probe record (no wire text) rejects as probe_not_anonymous', () => {
    const r = run({ requestJson: { ref: LOSSY_INT } })
    assert.equal(r.rejectedBy, 'probe_not_anonymous')
    const clean = run({ requestJson: { ref: 7 } })
    assert.equal(clean.confirmed, true, clean.reason)
  })

  test('raw wire text wins over a folded record for credential-key classification', () => {
    const r = run({
      requestBody: '{"password":"opaque-pass-value","name":"a"}',
      requestJson: { name: 'a' },
    })
    assert.equal(r.rejectedBy, 'credential_lifecycle')
  })

  test('sibling witness with a lost body never proves the guard auth-dependent', () => {
    const r = run({ requestBody: '{"user":{"name":"a"}}' }, { requestJson: { ref: LOSSY_INT } })
    assert.equal(r.rejectedBy, 'missing_non_public_premise')
    const clean = run({ requestBody: '{"user":{"name":"a"}}' }, { requestBody: '{"ref":7}' })
    assert.equal(clean.confirmed, true, clean.reason)
  })
})
