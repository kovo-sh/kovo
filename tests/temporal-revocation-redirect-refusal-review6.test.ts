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
import {
  encodedPathEndsSession,
  hasSessionEndToken,
} from '../src/server/core/http/session-end-token.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CASE_ID = 'r305-c10v16-p14-review6-caps-dup-nested-hash-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/oracles/temporal-revocation.ts'
const SESSION_END_FILE = 'src/server/core/http/session-end-token.ts'

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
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
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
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
    for (const p of ['/LOGout;v=1/all', '/doLOG%6fut', '/doLog;v=1/out'])
      assert.equal(encodedPathEndsSession(p), true, p)
    for (const p of [
      '/LOGin',
      '/SIGNin',
      '/doLOGin',
      '/userSIGNin',
      '/SSOLogin',
      '/OIDCAuthorize',
      '/BLOGOutlet',
      '/SIGNALOutput',
      '/CATALOGOffers',
    ])
      assert.equal(encodedPathEndsSession(p), false, p)
  })
})
