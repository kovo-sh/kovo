/**
 * R3-05 merge-2 review: after main moved temporal_revocation onto the shared positional auth-sink table, a grammar
 * OAuth2 / SAML protocol challenge on a session-end (logout / sign-out) target path is still refused at any position,
 * through the one shared session-end token table, alongside main's denial / non-challenge vetoes and clean twins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hasSessionEndToken } from '../src/server/core/http/session-end-token.ts'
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

const CASE_ID = 'r305-c10v16-p14-merge2-shared-classifier-redirect-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/oracles/temporal-revocation.ts'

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
describe('R3-05 merge-2: temporal_revocation protocol challenge never confirms on a session-end target (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 14)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 3)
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
})

describe('shared session-end token table (kernel protocol veto + read-only privileged guard)', () => {
  it('tokenizes decoded separators, camelCase edges and split log/sign + out/off pairs', () => {
    for (const t of [
      '/logout',
      '/en/sign-out.html',
      '/sign_out',
      'doLogout',
      'signOff',
      '/x/log-out-all',
      'SIGNOUT',
    ])
      assert.equal(hasSessionEndToken(t), true, t)
    for (const t of [
      '/login',
      '/blog/outlet',
      '/catalog',
      '/signin',
      '/oauth/authorize',
      '/signal/output',
    ])
      assert.equal(hasSessionEndToken(t), false, t)
  })
})

describe('R3-05 merge-2 delta: camelCase session-end targets read case-preserved (@kernel)', () => {
  const base = pinCase.c23Pins.find(p => p.id === 'oauth2-authorize-grammar-on-bare-logout-path')
  assert.ok(base, 'missing bare-logout pin')
  const swap = (path: string): UniversalImpactInput =>
    brand(
      JSON.parse(JSON.stringify(base.request).replaceAll('/logout', path)) as UniversalImpactInput,
    )
  for (const path of ['/doLogout', '/user/forceLogout', '/signOutAll', '/LogoutAll'])
    it(`FP protocol challenge on ${path} never confirms`, () => {
      const v = evaluateUniversalImpact(swap(path))
      assert.equal(v.confirmed, false, `${path}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', path)
    })
  it('TP twin: the same protocol challenge on a non-session-end path still confirms', () => {
    assert.equal(evaluateUniversalImpact(swap('/oauth/authorize')).confirmed, true)
  })
})

const DELTA_CASE_ID = 'r305-c10v16-p14-merge2-delta-session-end-token-fp'
const deltaCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${DELTA_CASE_ID}.json`), 'utf8'),
) as PinCase

describe('R3-05 merge-2 delta review: session-end token veto spellings (@kernel)', () => {
  it('delta corpus case is a rejecting FP case covering both kernel files', () => {
    assert.equal(deltaCase.id, DELTA_CASE_ID)
    assert.equal(deltaCase.side, 'fp')
    assert.equal(deltaCase.expected.confirmed, false)
    assert.ok(deltaCase.covers.files.includes(KERNEL_FILE))
    assert.ok(deltaCase.covers.files.includes('src/server/core/http/session-end-token.ts'))
  })
  for (const p of deltaCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateTemporalRevocation(req.input as TemporalRevocationInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
    })
  }
})
