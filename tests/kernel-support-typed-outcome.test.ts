/**
 * @kernel
 * Kernel-support status classification goes through the typed outcome fold (`foldStatus` + `outcomeIs*`, via the
 * fact-graph wire predicates) instead of raw HTTP status literals. These pins hold the polarity of each migrated site:
 * a denied-control credit needs an exact wire 401 / 403 (never a 404, a 2xx, or a non-integer status), and the
 * signed-URL control router sends only a wire 4xx to the unauth-mint variant, which still credits only 401 / 403.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { scanStatusLiterals } from '../scripts/check-status-literals.ts'
import {
  collectDeniedResourceControlTargets,
  type ConversionEntryLike,
} from '../src/server/kernel/support/conversion-guards.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import {
  isCleanDeniedExactTextTerminalControl,
  type TextExportEntryLike,
} from '../src/server/kernel/support/text-export-evidence.ts'

const ORIGIN = 'https://export-app.example.test'

type ControlEntry = ConversionEntryLike & {
  replayAttempt?: string | null
  cleanSession?: boolean | null
}

function deniedTargets(status: number | null): string[] {
  const control: ControlEntry = {
    exchangeId: 'ctl',
    origin: ORIGIN,
    step: { method: 'GET', status, arm: 'control', pathAndQuery: '/api/projects/7' },
  }
  const readback: ControlEntry = {
    exchangeId: 'rb',
    origin: ORIGIN,
    step: { method: 'GET', status: 200, pathAndQuery: '/api/tokens' },
  }
  return collectDeniedResourceControlTargets<ControlEntry>({
    citedReadbacks: [readback],
    controlPool: [control],
    segsOf: e => (e.step.pathAndQuery ?? '').split('?', 1)[0]!.split('/').filter(Boolean),
    isEligibleControl: () => true,
  })
}

test('denied-resource control hint: only a wire 401 / 403 control names a denied target', () => {
  assert.deepEqual(deniedTargets(401), ['GET /api/projects/7'])
  assert.deepEqual(deniedTargets(403), ['GET /api/projects/7'])
  for (const status of [200, 302, 404, 410, 422, 429, 500, 401.5, null])
    assert.deepEqual(deniedTargets(status), [], String(status))
})

function textControl(status: number | null): boolean {
  const step = { method: 'GET', pathAndQuery: '/api/tenants/acme/export.csv' }
  const term: TextExportEntryLike = { origin: ORIGIN, step: { ...step, status: 200 } }
  const ctrl: TextExportEntryLike = {
    origin: ORIGIN,
    cleanSession: true,
    step: { ...step, status },
  }
  return isCleanDeniedExactTextTerminalControl(ctrl, term)
}

test('structured-text export control: only a wire 401 / 403 is a clean denied control', () => {
  assert.equal(textControl(401), true)
  assert.equal(textControl(403), true)
  for (const status of [200, 204, 404, 400, 422, 500, 403.5, null])
    assert.equal(textControl(status), false, String(status))
})

const SIG = randomBytes(32).toString('base64url')

function mintWithControl(status: number | null) {
  const base = {
    origin: 'https://upload-app.example.test',
    method: 'POST',
    pathAndQuery: '/upload-url',
    requestBody: '{"filename":"report.json"}',
  }
  const control: SignedUrlMintExchange = { ...base, status, responseBody: '{"error":"rejected"}' }
  const probe: SignedUrlMintExchange = {
    ...base,
    status: 200,
    responseBody: JSON.stringify({
      uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`,
    }),
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

test('signed-URL unauth mint: a wire 4xx control routes to the unauth variant, which credits only 401 / 403', () => {
  for (const status of [401, 403]) {
    const v = mintWithControl(status)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.variant, 'unauth_write_mint')
  }
  for (const status of [400, 404, 409, 422, 429, 418]) {
    const v = mintWithControl(status)
    assert.equal(v.confirmed, false, String(status))
    assert.equal(v.rejectedBy, 'signed_url_control_not_auth_denied', String(status))
  }
  for (const status of [302, 500, 103, 404.5, null]) {
    const v = mintWithControl(status)
    assert.equal(v.confirmed, false, String(status))
    assert.equal(v.rejectedBy, 'signed_url_control_invalid', String(status))
  }
})

test('kernel support status sweep: migrated modules hold no raw HTTP status literal', () => {
  const expected: Readonly<Record<string, number>> = {
    'src/server/kernel/support/conversion-guards.ts': 0,
    'src/server/kernel/support/signed-url-mint.ts': 0,
    'src/server/kernel/support/signed-url-traversal.ts': 0,
    'src/server/kernel/support/text-export-evidence.ts': 0,
    // The credential-free login-bounce redirect set deliberately excludes 301; the typed fold has no redirect-class
    // vocabulary that keeps that exclusion, so it stays until the fold grows one.
    'src/server/kernel/support/missing-authentication.ts': 1,
  }
  for (const [file, count] of Object.entries(expected))
    assert.equal(scanStatusLiterals(file, readFileSync(file, 'utf8')).length, count, file)
})
