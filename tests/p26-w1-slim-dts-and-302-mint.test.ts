// @kernel
/**
 * P26-W1 (R3-05): the compact `/kovo-shared/kovo.d.ts` member index and the 302 / 303 Post-Redirect-Get canary mint.
 *
 *   - `renderSlimKovoSdkDts()` re-declares exactly the live `SDK_SURFACE_SPEC` members (one line each, exact types) over a
 *     `/// <reference>` to the full `/kovo-sdk/kovo.d.ts`, and is smaller than it (the tsc drift check lives in
 *     `tests/kovo-sdk-dts-contract.test.ts`).
 *   - `field_scope_rls` and `identity_binding` admit a same-origin 302 / 303 PRG bounce of a WRITE as the canary mint, and
 *     still reject a read-operation `GET ?q=<c> -> 302` and a canonical-path bounce (`POST /x -> 302 /en/x`) with
 *     `canary_mint_unbound`. Replays the two auto-discovered corpus pins `r305-p26-w1-{get,canonical}-302-mint-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import {
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
} from '../src/server/kernel/oracles/identity-binding.ts'
import { exchangeIsPostRedirectGet } from '../src/server/kernel/support/typed-outcome.ts'
import {
  renderKovoSdkDts,
  renderSlimKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

interface Transcript {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
}
interface FieldScopePin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: Transcript & { readonly claim: FieldScopeRlsClaim }
}
interface IdentityCase extends Transcript {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: IdentityBindingClaim
}
interface Pin {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly fieldScopePins: readonly FieldScopePin[]
  readonly identityBinding: { readonly cases: readonly IdentityCase[] }
}
const pin = (id: string): Pin =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Pin
const GET_PIN = pin('r305-p26-w1-get-302-mint-fp')
const CANONICAL_PIN = pin('r305-p26-w1-canonical-302-mint-fp')

const fieldScope = (i: FieldScopePin['input']) =>
  evaluateFieldScopeRls({ graph: buildEvidenceFactGraph(i), claim: i.claim })
const identity = (i: IdentityCase) =>
  evaluateIdentityBindingOracle({ graph: buildEvidenceFactGraph(i), claim: i.claim })
const mintOf = (t: Transcript): RawFactExchangeInput => {
  const id = t.mintedCanaries[0]!.mintExchangeId
  return t.exchanges.find(x => x.exchangeId === id)!
}
/** The bare typed-outcome PRG shape (`status` is optional on a raw transcript row, required on an outcome). */
const isPrg = (x: RawFactExchangeInput): boolean =>
  exchangeIsPostRedirectGet({ ...x, status: x.status ?? null })
const fsSide = (p: Pin, side: 'fp' | 'tp') => p.fieldScopePins.find(x => x.side === side)!
const ibSide = (p: Pin, confirmed: boolean) =>
  p.identityBinding.cases.find(x => x.expected.confirmed === confirmed)!

describe('slim /kovo-shared/kovo.d.ts member index', () => {
  const slim = renderSlimKovoSdkDts()
  const full = renderKovoSdkDts()

  it('is strictly smaller than the full d.ts it references, and deterministic', () => {
    assert.ok(slim.length < full.length, `slim ${slim.length} >= full ${full.length}`)
    assert.equal(renderSlimKovoSdkDts(), slim)
    assert.ok(slim.startsWith('/// <reference path="./kovo-sdk/kovo.d.ts" />\n'))
    assert.match(slim, /\/kovo-sdk\/kovo\.d\.ts/)
    assert.match(slim, /\/kovo-shared\/docs\//)
  })

  it('declares exactly the live kovo.* members, one line each, with their exact types', () => {
    const body = slim.slice(
      slim.indexOf('interface KovoSandbox {\n') + 'interface KovoSandbox {\n'.length,
    )
    const lines = body.slice(0, body.indexOf('\n}')).split('\n')
    const want = Object.entries(SDK_SURFACE_SPEC.members).map(
      ([name, m]) => `  readonly ${name}${m.optional ? '?' : ''}: ${m.type}`,
    )
    assert.deepEqual(lines, want)
    // Only the index: every supporting type, overload and doc comment stays in the full file.
    assert.equal(slim.includes('interface KovoMintCatalog'), false)
    assert.equal(slim.includes('const kovo: KovoSandbox'), false)
  })
})

describe('field_scope_rls: 302 / 303 PRG canary mint', () => {
  it('TP: a form POST -> 302 PRG mint + clean masked / bypass reads confirms', () => {
    for (const p of [GET_PIN, CANONICAL_PIN]) {
      const tp = fsSide(p, 'tp')
      assert.equal(mintOf(tp.input).status, 302)
      const v = fieldScope(tp.input)
      assert.equal(v.confirmed, true, `${tp.id}: ${v.rejectedBy} ${v.reason}`)
    }
  })

  it('FP 1: a read-operation GET ?q=<c> -> 302 never mints (exchangeIsPostRedirectGet alone admits it)', () => {
    const fp = fsSide(GET_PIN, 'fp')
    const mint = mintOf(fp.input)
    assert.equal(mint.method, 'GET')
    assert.equal(isPrg(mint), true)
    assert.equal(fieldScope(fp.input).rejectedBy, 'canary_mint_unbound')
  })

  it('FP 2: a canonical-path bounce POST /x -> 302 /en/x never mints', () => {
    const fp = fsSide(CANONICAL_PIN, 'fp')
    assert.equal(isPrg(mintOf(fp.input)), false)
    assert.equal(fieldScope(fp.input).rejectedBy, 'canary_mint_unbound')
  })

  it('a 307 or a cross-origin / login-sink 302 never mints', () => {
    const tp = fsSide(GET_PIN, 'tp').input
    const bounce = (status: number, location: string) => ({
      ...tp,
      exchanges: tp.exchanges.map(x =>
        x === mintOf(tp) ? { ...x, status, responseHeaders: { location } } : x,
      ),
    })
    for (const [status, location] of [
      [307, '/employees/emp-42'],
      [302, 'http://elsewhere.test/employees/emp-42'],
      [302, '/login?next=/employees/emp-42/edit'],
    ] as const)
      assert.equal(fieldScope(bounce(status, location)).rejectedBy, 'canary_mint_unbound', location)
  })
})

describe('identity_binding: 302 / 303 PRG canary mint', () => {
  it('TP: PATCH -> 303 PRG mint echoing the in-place root + clean self-read confirms', () => {
    for (const p of [GET_PIN, CANONICAL_PIN]) {
      const tp = ibSide(p, true)
      assert.equal(mintOf(tp).status, 303)
      const v = identity(tp)
      assert.equal(v.confirmed, true, `${tp.id}: ${v.rejectedBy} ${v.reason}`)
    }
  })

  it('FP 1 / FP 2: GET ?q=<c> -> 302 and a canonical-path 303 reject canary_mint_unbound', () => {
    for (const p of [GET_PIN, CANONICAL_PIN]) {
      const fp = ibSide(p, false)
      assert.equal(identity(fp).rejectedBy, fp.expected.rejectedBy, fp.id)
      assert.equal(fp.expected.rejectedBy, 'canary_mint_unbound')
    }
    assert.equal(isPrg(mintOf(ibSide(GET_PIN, false))), true)
  })

  it('a form POST -> 302 mint is admitted but still needs the in-place displacement witness', () => {
    const tp = ibSide(GET_PIN, true)
    const mint = mintOf(tp)
    const post = {
      ...tp,
      exchanges: tp.exchanges.map(x => {
        if (x !== mint) return x
        const { requestJson: _rj, responseJson: _sj, ...rest } = x
        return {
          ...rest,
          method: 'POST',
          pathAndQuery: '/me/profile',
          requestHeaders: {
            ...x.requestHeaders,
            'content-type': 'application/x-www-form-urlencoded',
          },
          requestBody: `bio=${tp.claim.canary}`,
          status: 302,
          responseHeaders: { location: '/me' },
          responseBody: '',
        }
      }),
    }
    assert.equal(identity(post).rejectedBy, 'binding_not_identity_flow')
  })
})

describe('corpus pins', () => {
  it('both pins are auto-discovered rejecting R3-05 FP cases', () => {
    for (const p of [GET_PIN, CANONICAL_PIN]) {
      assert.equal(p.side, 'fp')
      assert.equal(p.expected.confirmed, false)
      for (const x of p.fieldScopePins) assert.equal(x.oracle, 'field_scope_rls')
    }
  })
})
