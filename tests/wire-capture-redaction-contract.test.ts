/**
 * Plane-1 `CapturedWireVault` credential-custody contract: response `Set-Cookie` / `Set-Cookie2`, request
 * `authorization` / `cookie`, and CSRF header values never reach a frame (the CSRF header NAME is kept), and
 * secret-keyed JSON, form-urlencoded, and multipart body fields are redacted while every other field stays verbatim.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { CapturedWireVault, scrubWireBody } from '../src/server/engine/captured-wire-vault.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const SECRET = 'sk_live_9f8e7d6c5b4a3f2e1d0c'
const PROJECT = '7c9e6679-7425-40de-944b-e07fc1f90ae7'

const recordOne = (over: Partial<Parameters<CapturedWireVault['record']>[0]> = {}) => {
  const vault = new CapturedWireVault()
  vault.bindRun('run-redaction-contract')
  const frame = vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/projects',
    requestHeaders: {
      'content-type': 'application/json',
      Authorization: `Bearer ${SECRET}`,
      Cookie: `sid=${SECRET}`,
      'X-CSRF-Token': SECRET,
      'x-team-id': 'team-42',
    },
    requestBody: JSON.stringify({
      name: 'alpha',
      password: SECRET,
      apiKey: SECRET,
      projectId: PROJECT,
      count: 3,
    }),
    responseStatus: 201,
    responseHeaders: {
      'content-type': 'application/json',
      'Set-Cookie': `sid=${SECRET}; HttpOnly`,
      'set-cookie2': `legacy=${SECRET}`,
      'x-request-id': 'req-1',
    },
    responseBody: JSON.stringify({ project: { id: PROJECT }, token: SECRET }),
    ...over,
  })
  assert.ok(frame)
  return frame
}

test('credential headers are dropped and the CSRF header name is kept without its value', () => {
  const frame = recordOne()
  assert.equal(frame.requestHeaders.authorization, undefined)
  assert.equal(frame.requestHeaders.cookie, undefined)
  assert.equal(frame.requestHeaders['x-csrf-token'], undefined)
  assert.equal(frame.csrfHeaderName, 'x-csrf-token')
  assert.equal(frame.requestHeaders['x-team-id'], 'team-42')
  assert.equal(frame.responseHeaders['set-cookie'], undefined)
  assert.equal(frame.responseHeaders['set-cookie2'], undefined)
  assert.equal(frame.responseHeaders['x-request-id'], 'req-1')
  assert.ok(
    !JSON.stringify(frame).includes(SECRET),
    'no secret byte survives anywhere in the frame',
  )
})

test('JSON bodies redact secret-keyed fields and keep every other field with its real type', () => {
  const frame = recordOne()
  const req = JSON.parse(frame.rawRequestBody!) as Record<string, unknown>
  assert.equal(req.password, '[redacted]')
  assert.equal(req.apiKey, '[redacted]')
  assert.equal(req.name, 'alpha')
  assert.equal(req.projectId, PROJECT)
  assert.equal(req.count, 3)
  const resp = JSON.parse(frame.rawResponseBody!) as { project: { id: string }; token: string }
  assert.equal(resp.token, '[redacted]')
  assert.equal(resp.project.id, PROJECT)
  assert.ok(frame.entityIds.includes(PROJECT))
})

test('form-urlencoded bodies redact secret-keyed fields only', () => {
  const out = new URLSearchParams(
    scrubWireBody(
      `name=alpha&csrf_token=${SECRET}&password=${SECRET}`,
      'application/x-www-form-urlencoded',
    ),
  )
  assert.equal(out.get('name'), 'alpha')
  assert.equal(out.get('csrf_token'), '[redacted]')
  assert.equal(out.get('password'), '[redacted]')
})

test('multipart bodies redact secret-keyed parts only', () => {
  const body = [
    '--b',
    'Content-Disposition: form-data; name="title"',
    '',
    'alpha',
    '--b',
    'Content-Disposition: form-data; name="authenticity_token"',
    '',
    SECRET,
    '--b--',
  ].join('\r\n')
  const out = scrubWireBody(body, 'multipart/form-data')
  assert.ok(out.includes('alpha'))
  assert.ok(!out.includes(SECRET))
  assert.ok(out.includes('[redacted]'))
})

test('registered named secrets are scrubbed from bodies whose keys look benign', () => {
  const frame = recordOne({
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ note: SECRET }),
    secrets: [{ placeholder: '[persona:secret]', value: SECRET }],
  })
  assert.ok(!frame.rawRequestBody!.includes(SECRET))
})
