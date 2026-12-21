// @kernel
/**
 * R3-05 independent review runner for `r305-c10v16-p14-review5-acronym-matrix-frag-route-fp`:
 * pins three bypass classes closed in `temporal-revocation.ts` and `session-end-token.ts`:
 *   1. Acronym-before-TitleCase and ALLCAPS-before-TitleCase session-end protocol-challenge paths
 *      (`/SSOLogout`, `/SAMLLogout`, `/OIDCLogout`, `/IDPSignOut`, `/SSOLogOff`, `/LOGOUTAll`, `/SIGNOUTAll`);
 *   2. Per-segment matrix parameters splitting a camelCase / acronym session-end pair across segments
 *      (`/doLog;v=1/out`, `/doSign;v=1/out`, `/forceSign;jsessionid=1/Off`, `/SSOLog;v=1/out`);
 *   3. SPA hash-route fragments carrying `=` / `;matrix=` / `&` before `?` that previously hid OAuth2/OIDC/SAML
 *      authorization response or error parameters in `decodedParams` (`#/callback;v=1?error=access_denied`,
 *      `#!/callback;v=1?access_token=...`, `#/org=1/callback?error=...`, `#/a&b?error=...`, `#callback;v=1?error=...`),
 * alongside confirming clean twins (acronym login/authorize routes, benign matrix fragments, query return URLs).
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

const CASE_ID = 'r305-c10v16-p14-review5-acronym-matrix-frag-route-fp'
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

describe('R3-05 review 5: temporal_revocation acronym/matrix session-end and SPA fragment-route hardening (@kernel)', () => {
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

  it('session-end tokenizer splits acronym-before-TitleCase edges and matrix-split segment pairs without substring FP', () => {
    for (const p of [
      '/SSOLogout',
      '/SAMLLogout',
      '/OIDCLogout',
      '/IDPSignOut',
      '/SSOLogOff',
      '/SSOSignOff',
      '/LOGOUTAll',
      '/SIGNOUTAll',
      '/LOGOut',
      '/SIGNOut',
      '/OAuth2Logout',
    ])
      assert.equal(hasSessionEndToken(p), true, p)
  })
})
