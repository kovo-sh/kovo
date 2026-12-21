// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review6-caps-dup-nested-hash-fp`:
 * pins four bypass classes closed in `session-end-token.ts` and `temporal-revocation.ts`:
 *   1. ALLCAPS-to-lowercase session-end verbs (`/LOGout`, `/SIGNout`, `/LOGoff`, `/SIGNoff`, `/doLOGout`,
 *      `/userSIGNout`, `/LOGoutAll`, `/SIGNoutAll`, `/doLOGoff`, `/doSIGNoff`, `/v2LOGout`, `/LOGout;v=1/all`,
 *      `/doLOG%6fut`) previously split across the verb by unconditional acronym-edge splitting;
 *   2. Case-variant duplicate OAuth2 authorization-request parameters (`response_type` / `client_id`) and mixed
 *      SAML+OAuth2 protocol-challenge redirects;
 *   3. Nested `#` fragment sections carrying OAuth2/OIDC/SAML authorization responses, errors, or malformed escapes
 *      behind a hash route (`#/callback#error=...`, `#/callback#access_token=...`, `#/app#/callback?error=...`);
 *   4. Non-canonical query `login_required` error parameters (uppercase key / double-`?` prefix) outside canonical
 *      OAuth2 error grammar,
 * alongside confirming clean twins (mixed-case login routes, canonical `login_required`, benign nested hash anchors,
 * and canonical OAuth2/SAML protocol challenges).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hasSessionEndToken } from '../src/server/core/http/session-end-token.ts'
import {
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
  type LegacyTemporalArm as WitnessedWireExchange,
  type LegacyTemporalInput as TemporalRevocationInput,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-c10v16-p14-review6-caps-dup-nested-hash-fp'
const settle = (i: TemporalRevocationInput) => settleLegacyTemporalPin(CASE_ID, i)
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = TEMPORAL_CAUSAL_ADAPTER
const SESSION_END_FILE = 'src/server/core/http/session-end-token.ts'

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: TemporalRevocationInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinCase

describe('R3-05 review 6: temporal_revocation mixed-case session-end, dup/mixed protocol, nested-hash, and canonical login_required hardening (@kernel)', () => {
  it('corpus case is a rejecting FP case covering both touched kernel files', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.covers.files.includes(SESSION_END_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 20)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 6)
  })

  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = p.request
      const v = settle(req.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}`)
    })
  }

  it('session-end tokenizer catches ALLCAPS-to-lowercase session-end spellings without breaking acronym or clean-twin paths', () => {
    for (const p of [
      '/LOGout',
      '/SIGNout',
      '/LOGoff',
      '/SIGNoff',
      '/doLOGout',
      '/userSIGNout',
      '/LOGoutAll',
      '/SIGNoutAll',
      '/doLOGoff',
      '/doSIGNoff',
      '/v2LOGout',
      '/LOGout.php',
      '/doLOGout.php',
      '/SSOLogout',
      '/LOGOUTAll',
    ])
      assert.equal(hasSessionEndToken(p), true, p)
  })
})
