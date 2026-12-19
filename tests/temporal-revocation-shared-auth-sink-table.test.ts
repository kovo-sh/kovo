// @kernel
/**
 * Post-merge P0 pmr-d19ffda24976: the temporal_revocation cookie-auth 3xx refusal arm reads the auth-sink kind from
 * the one shared positional table (`authSinkPathKind` in core/http/next-flight.ts, behind `isAuthRedirectTarget`),
 * never a kernel-local wordlist. Pins (1) the corpus case `r305-pmr-d19ffda24976-shared-auth-sink-subroute-fp`,
 * (2) the shared classifier, (3) oracle <-> classifier and fold <-> classifier agreement (drift), and (4) the absence
 * of a second segment list in the kernel oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { authSinkPathKind, isAuthRedirectTarget } from '../src/server/core/http/next-flight.ts'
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

const CASE_ID = 'r305-pmr-d19ffda24976-shared-auth-sink-subroute-fp'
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
const tp = brand(
  pinCase.c23Pins.find(p => p.id === 'clean-twin-login-query-login-required-confirms')!.request,
).input as TemporalRevocationInput

const withLocation = (tag: string, location: string): TemporalRevocationInput => ({
  ...tp,
  anonControl: sealWitnessedWireExchange({
    ...tp.anonControl,
    hostWitness: createHostVerifiedExchangeWitness(`w-pmr-d19-a-${tag}`),
    responseHeaders: { location },
  }),
  revocationEffect: {
    before: tp.revocationEffect!.before,
    after: sealWitnessedWireExchange({
      ...tp.revocationEffect!.after,
      hostWitness: createHostVerifiedExchangeWitness(`w-pmr-d19-ea-${tag}`),
      responseHeaders: { location },
    }),
  },
})

/** Path -> expected shared kind. */
const KINDS: readonly (readonly [string, 'login_challenge' | 'non_challenge' | null])[] = [
  ['/login', 'login_challenge'],
  ['/login.php', 'login_challenge'],
  ['/en/login', 'login_challenge'],
  ['/pt-br/sign-in', 'login_challenge'],
  ['/auth', 'login_challenge'],
  ['/auth/login', 'login_challenge'],
  ['/api/auth', 'login_challenge'],
  ['/api/auth/signin', 'login_challenge'],
  ['/users/login', 'login_challenge'],
  ['/session/login', 'login_challenge'],
  ['/users/login/sso', 'login_challenge'],
  ['/oauth/authorize', 'login_challenge'],
  ['/session-expired', 'login_challenge'],
  ['/forbidden', 'non_challenge'],
  ['/en/forbidden.html', 'non_challenge'],
  ['/reauthenticate', 'non_challenge'],
  ['/users/forbidden', 'non_challenge'],
  ['/login/forbidden', 'non_challenge'],
  ['/login/logout', 'non_challenge'],
  ['/login/denied', 'non_challenge'],
  ['/en/sso/sign-out', 'non_challenge'],
  ['/oauth/callback', 'non_challenge'],
  ['/oidc/callback', 'non_challenge'],
  ['/users/login/error', 'non_challenge'],
  ['/api/auth/session', 'non_challenge'],
  ['/auth/login/reauth', 'non_challenge'],
  ['/', null],
  ['/logout', null],
  ['/home', null],
  ['/docs/auth/login', null],
  ['/auth/signout', null],
  ['/api/auth/logout', null],
  ['/users/profile', null],
]

describe('pmr-d19ffda24976: temporal_revocation auth-sink kind comes from the shared positional table (@kernel)', () => {
  it('corpus case is a rejecting FP case covering temporal-revocation.ts', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(KERNEL_FILE))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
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

  it('authSinkPathKind classifies login challenges vs non-challenge auth sinks positionally', () => {
    for (const [path, kind] of KINDS) assert.equal(authSinkPathKind(path), kind, path)
  })

  it('the shared fold and the kernel oracle never drift from authSinkPathKind', () => {
    for (const [path, kind] of KINDS) {
      assert.equal(isAuthRedirectTarget(path), kind !== null, `fold: ${path}`)
      const v = evaluateTemporalRevocation(withLocation(path.replace(/\W+/g, '-'), path))
      assert.equal(v.confirmed, kind === 'login_challenge', `oracle: ${path} (${v.rejectedBy})`)
      if (!v.confirmed) assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', path)
    }
  })

  it('the kernel oracle keeps no second auth-segment list (equality / switch / regex on sink words)', () => {
    const text = readFileSync(join(ROOT, KERNEL_FILE), 'utf8')
    const words = new Set(
      'login signin sign-in sso oauth oidc saml forbidden reauth reauthenticate error callback session logout signout sign-out log-out denied'.split(
        ' ',
      ),
    )
    const hits: string[] = []
    const sf = ts.createSourceFile(KERNEL_FILE, text, ts.ScriptTarget.Latest, true)
    const visit = (n: ts.Node): void => {
      if (
        ts.isBinaryExpression(n) &&
        [
          ts.SyntaxKind.EqualsEqualsEqualsToken,
          ts.SyntaxKind.ExclamationEqualsEqualsToken,
        ].includes(n.operatorToken.kind)
      ) {
        for (const side of [n.left, n.right])
          if (ts.isStringLiteral(side) && words.has(side.text)) hits.push(side.text)
      }
      if (ts.isCaseClause(n) && ts.isStringLiteral(n.expression) && words.has(n.expression.text))
        hits.push(n.expression.text)
      if (ts.isRegularExpressionLiteral(n) && [...words].some(w => n.text.includes(w)))
        hits.push(n.text)
      ts.forEachChild(n, visit)
    }
    visit(sf)
    assert.deepEqual(hits, [])
    const sharedImport = sf.statements.some(
      st =>
        ts.isImportDeclaration(st) &&
        ts.isStringLiteral(st.moduleSpecifier) &&
        st.moduleSpecifier.text === '../../core/http/next-flight.ts' &&
        st.importClause?.namedBindings !== undefined &&
        ts.isNamedImports(st.importClause.namedBindings) &&
        st.importClause.namedBindings.elements.some(e => e.name.text === 'authSinkPathKind'),
    )
    assert.ok(
      sharedImport,
      'temporal-revocation.ts must import authSinkPathKind from next-flight.ts',
    )
  })
})
