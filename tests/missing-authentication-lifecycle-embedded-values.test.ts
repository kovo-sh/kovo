// @kernel
/**
 * c60-6e3b2aa8fedc: which values of an unread response the credential-carrier scan of
 * `missing-authentication-lifecycle.ts` compares with the anonymous probe, over the ports production injects.
 * The whole-receipt replay is `clean-twin-embedded-unread-capability-6e3b2aa8fedc.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { TRANSPORT_HEADERS } from '../src/server/core/http/rfc-transport-headers.ts'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import {
  stepBodyFields,
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY,
} from '../src/server/kernel/invariants/impact-step-custody.ts'
import { isCredentialIssuanceSegments } from '../src/server/kernel/support/conversion-guards.ts'
import { literalWireValues, readBodyJson } from '../src/server/kernel/support/json-leaves.ts'
import { carrierBodyOf } from '../src/server/kernel/support/missing-authentication-binary-upload.ts'
import { missingAuthLifecycle } from '../src/server/kernel/support/missing-authentication-lifecycle.ts'

const { outOfBandCredential } = missingAuthLifecycle({
  anonymousHandle: handle => !handle,
  credentialless: () => true,
  transportHeaderName: name => TRANSPORT_HEADERS.has(name),
  responseJson: readBodyJson,
  literalValues: literalWireValues,
  bodyFields: stepBodyFields,
  bodyText: stepBodyText,
  bodyUnread: step => stepBodyJson(step) === UNREAD_BODY,
  carrierBody: step => carrierBodyOf(stepBodyText(step)),
  issuanceSegments: isCredentialIssuanceSegments,
})
const NO_SESSION = {
  isAnonSession: () => false,
  isIssuer: () => false,
  synchronizerKeys: () => new Set<string>(),
  mirrorHeader: () => null,
  anonymousSessionMisses: () => ['probe_session_unproven'] as const,
}
const step = (o: Partial<ImpactStep>): ImpactStep => ({
  id: 'x',
  arm: 'setup',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 200,
  actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
  ...o,
})
/** The veto of a probe sending `sent` beside a read whose repeated key holds `literal` twice. */
const vetoOf = (literal: string, sent: string, pathAndQuery = '/api/notes'): string | null => {
  const probe = {
    exchangeId: 'p',
    step: step({ pathAndQuery, requestBody: JSON.stringify({ ref: sent }) }),
  }
  const body = `{"a":"${literal}","a":"${literal}"}`
  const read = { exchangeId: 'r', step: step({ method: 'GET', pathAndQuery: '/api/link', body }) }
  assert.equal(readBodyJson(read.step).kind, 'unread')
  return outOfBandCredential(probe, [probe, read], NO_SESSION)
}

const T = 'k7Qw92LmXp4Zt8Rb'
const LINK = 'https://links.example.invalid'

test('FP: a value embedded in a longer literal of an unread response vetoes the probe that presents it', () => {
  for (const literal of [
    T,
    `${LINK}/j?t=${T}`,
    `${LINK}/j/${T}/go`,
    `${LINK}/go?to=%2Fj%3Ft%3D${T}`,
    `${LINK}/go?to=%252Fj%253Ft%253D${T}`,
    `Ticket ${T}`,
    `tkt_${T}`,
  ]) {
    assert.match(vetoOf(literal, T) ?? '', /unread/, literal)
    // The probe may wrap the value too, or present it in its path.
    assert.match(vetoOf(literal, `urn:t:${T}`) ?? '', /unread/, literal)
    assert.match(vetoOf(literal, 'hi', `/api/notes/${T}`) ?? '', /unread/, literal)
  }
  assert.match(vetoOf(`${LINK}/j?t=v1.k7Q-w92-LmX`, 'k7Q-w92-LmX') ?? '', /unread/)
})

test('FP: an embedded value outside the unreserved alphabet, or with no delimiter, vetoes the probe that presents it', () => {
  const base64 = 'aB3x+dE5fG/hJ7k9Q'
  const spaced = 'ab3x de5f hj7k'
  for (const [literal, sent] of [
    [`Ticket ${base64}`, base64],
    [`${LINK}/j?t=${base64}`, base64],
    [`${LINK}/j?t=${encodeURIComponent(base64)}`, base64],
    [`Code: ${spaced}`, spaced],
    [`${LINK}/j?t=%E2%80%94${T}`, T],
  ] as const) {
    assert.match(vetoOf(literal, sent) ?? '', /unread/, literal)
    assert.match(
      vetoOf(literal, 'hi', `/api/notes/${encodeURIComponent(sent)}`) ?? '',
      /unread/,
      literal,
    )
    assert.equal(vetoOf(literal, 'zQ8w+rT2yU/iO4p6S'), null, literal)
  }
  // A link to the probed route itself is no presented value.
  assert.equal(vetoOf(`${LINK}/api/notes`, 'hello'), null)
})

test('TP twin: an unread response the probe presents no value of leaves the probe anonymous', () => {
  for (const literal of [
    `${LINK}/j?t=${T}`,
    `Ticket ${T}`,
    `${LINK}/go?to=%252Fj%253Ft%253D${T}`,
  ]) {
    assert.equal(vetoOf(literal, 'm4Xz81VbNq7Ys3Ud'), null, literal)
    assert.equal(vetoOf(literal, 'hello'), null, literal)
  }
  // Short words shared by a link and the probe are no credential.
  assert.equal(vetoOf('/api/notes/new', 'notes', '/api/notes'), null)
})
