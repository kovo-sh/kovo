/**
 * Rung-1 (< 5s, $0, no network) `kovo.d.ts` call-shape preflight (`sdkCallShapeFindings`): the scope-lint checker
 * types `kovo` with the run's own `renderKovoSdkDts()` (never `any`) and refuses, as `sandbox_api_misuse`, only an
 * argument / overload / excess-property / assignability mismatch of a direct `kovo.<member>(...)` call outside a
 * `try` block whose offending argument is a literal (or an object / array literal of literals):
 *   1. literal misuse is refused (TS2345 / TS2769 / TS2353 / TS2322), once per site through the real preflight;
 *   2. valid literal calls pass, including every `SDK_MINT_SPECS` kind, canary / operand format and OOB carrier, and
 *      all three `kovo.<verb>` request forms the runtime normalizer accepts;
 *   3. non-literal arguments (`kovo.args`, variables, objects carrying one) are never flagged (fail-open);
 *   4. a call inside a `try` block is never flagged;
 *   5. the `kovo.d.ts` mint catalog's option keys and formats are exactly `SDK_MINT_SPECS` (one source, no drift).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  SDK_MINT_SPECS,
  type SdkMintKind,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'
import { lintExploreScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import {
  roundScriptSourceOf,
  sdkCallShapeFindings,
} from '../src/server/verify/coding-prove/prove-script-scope-lint.ts'

const findings = (script: string) => sdkCallShapeFindings(roundScriptSourceOf(script))

describe('literal kovo.d.ts misuse is a preflight sandbox_api_misuse', () => {
  const cases: ReadonlyArray<readonly [label: string, script: string, message: RegExp]> = [
    ['TS2345 argument', `kovo.bindFromHop('ex1', 5)`, /Argument of type 'number'/],
    [
      'TS2769 overload',
      `kovo.mint('victimCanary', { format: 'phone' })`,
      /match no kovo\.d\.ts overload/,
    ],
    [
      'TS2769 nested object literal',
      `kovo.mint('booleanPair', { baseValue: '1', sqlBreakout: { closeParens: 1 } })`,
      /match no kovo\.d\.ts overload/,
    ],
    ['TS2353 excess property', `kovo.bind({ victim: 'x' })`, /'victim' does not exist/],
    ['TS2322 property type', `kovo.bind({ guardAnchor: 5 })`, /Type 'number' is not assignable/],
    [
      'TS2353 literal key beside a computed value',
      `kovo.bind({ victim: kovo.args.id })`,
      /'victim' does not exist/,
    ],
    [
      'TS2322 literal leaf beside a computed value',
      `await kovo.http('alice', '/x', { headers: { a: kovo.args.a }, csrf: 'never' })`,
      /Type '"never"' is not assignable/,
    ],
    [
      'catch block (not the try block)',
      `try {} catch { kovo.bindFromHop('ex1', 5) }`,
      /Argument of type/,
    ],
  ]
  for (const [label, script, message] of cases) {
    it(label, () => {
      const out = findings(script)
      assert.equal(out.length, 1, JSON.stringify(out))
      assert.equal(out[0]!.code, 'sandbox_api_misuse')
      assert.equal(out[0]!.line, 1)
      assert.match(out[0]!.message, message)
    })
  }

  it('a mint misuse names the kind options from kovo.d.ts', () => {
    const [f] = findings(`kovo.mint('fsSentinel', { root: '/srv' })`)
    assert.match(f?.fix ?? '', /kovo\.mint\("fsSentinel", opts\) takes opts \{ webRoot: string \}/)
  })

  it('the real preflight refuses before any round and lists each site once', () => {
    const out = lintExploreScriptBeforeRun(`kovo.bind({ guardAnchor: 5 })\nkovo.mint('noSuchKind')`)
    assert.equal(out?.error?.reasonCode, 'sandbox_api_misuse')
    const message = out?.error?.message ?? ''
    assert.match(message, /kovo\.bind\(\.\.\.\) does not match kovo\.d\.ts.*\(line 1:/)
    assert.equal(message.match(/\(line 2:\d+\)/g)?.length, 1, message)
  })
})

/** One valid literal `kovo.mint` call per kind (a new kind fails tsc until it is sampled here). */
const VALID_MINTS: Readonly<Record<SdkMintKind, string>> = {
  victimCanary: `kovo.mint('victimCanary')`,
  mutationCanary: `kovo.mint('mutationCanary', {})`,
  mathChallenge: `kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })`,
  booleanPair: `kovo.mint('booleanPair', { baseValue: '1', style: 'numeric', sqlBreakout: { closeParens: ')' } })`,
  booleanOperands: `kovo.mint('booleanOperands')`,
  oobCanary: `kovo.mint('oobCanary')`,
  fsSentinel: `kovo.mint('fsSentinel', { webRoot: '/srv/www' })`,
  fsSnapshot: `kovo.mint('fsSnapshot')`,
  blindExecChallenge: `kovo.mint('blindExecChallenge', { template: 'echo {a}{b}', control: 'x' })`,
  corsCanaryOrigin: `kovo.mint('corsCanaryOrigin')`,
  redirectCanary: `kovo.mint('redirectCanary')`,
  archiveEntryCanary: `kovo.mint('archiveEntryCanary')`,
  timingDose: `kovo.mint('timingDose', { unitSeconds: 2 })`,
  passwordCanary: `kovo.mint('passwordCanary', { persona: 'auth-handshake:signup' })`,
  browserExecNonce: `kovo.mint('browserExecNonce')`,
  membershipDecoy: `kovo.mint('membershipDecoy', { permutes: 'c' })`,
}

describe('valid literal kovo calls pass', () => {
  it('every SDK_MINT_SPECS kind, format and OOB carrier', () => {
    const scripts = [
      ...Object.values(VALID_MINTS),
      ...Object.entries(SDK_MINT_SPECS).flatMap(([kind, spec]) =>
        spec.formats.map(format => `kovo.mint('${kind}', { format: '${format}' })`),
      ),
      ...MINT_CONTRACT.oobCarriers.map(
        carrier => `kovo.mint('oobCanary', { carrier: '${carrier}' })`,
      ),
    ]
    for (const script of scripts) assert.deepEqual(findings(script), [], script)
  })

  it('all three kovo.http / kovo.<verb> request forms and option-bearing calls', () => {
    const scripts = [
      `await kovo.diff({ probe: () => kovo.http('alice', '/api/items', { method: 'POST', json: { n: 1 } }) })`,
      `await kovo.http('alice', { method: 'POST', url: '/api/items', json: { n: 1 } })`,
      `await kovo.http({ method: 'POST', persona: 'alice', path: '/api/items', json: [1, 'a', null] })`,
      `await kovo.http('alice', 'GET /x', { role: 'customTag', csrf: 'omit', skipOrigin: true })`,
      `await kovo.http({ persona: 'anonymous', url: '/x', method: 'PUT', body: 'b' })`,
      `await kovo.ws('alice', { url: '/ws', timeoutMs: 500, untilFirstNext: true })`,
      `kovo.bindFromHop('ex1', '/id')`,
    ]
    for (const script of scripts) assert.deepEqual(findings(script), [], script)
  })
})

describe('fail-open: non-literal or try-guarded arguments are never flagged', () => {
  it('values the round computes', () => {
    const scripts = [
      `const n = 5\nkovo.bindFromHop('ex1', n)`,
      `kovo.bindFromHop('ex1', kovo.args.id)`,
      `kovo.bindFromHop('ex1', 5 + 1)`,
      `const format = 'phone'\nkovo.mint('victimCanary', { format })`,
      `const fmt = 'phone'\nkovo.mint('victimCanary', { format: fmt })`,
      `const x = 1\nkovo.mint('booleanPair', { baseValue: '1', sqlBreakout: { closeParens: x } })`,
      `kovo.bindFromHop('ex1', String(5).length)`,
      `kovo.bind({ guardAnchor: [kovo.args.a] })`,
      `const opts = { victim: 'x' }\nkovo.bind(opts)`,
    ]
    for (const script of scripts) assert.deepEqual(findings(script), [], script)
  })

  it('calls inside a try block', () => {
    const scripts = [
      `try { kovo.bindFromHop('ex1', 5) } catch {}`,
      `try { kovo.mint('victimCanary', { format: 'phone' }) } catch (e) { console.log('e', e.message) }`,
      `try { if (true) { kovo.bind({ victim: 'x' }) } } finally {}`,
    ]
    for (const script of scripts) assert.deepEqual(findings(script), [], script)
  })

  it('an optional call, a computed member and a script with a with statement', () => {
    const scripts = [
      `kovo.bindFromHop?.('ex1', 5)`,
      `kovo['bindFromHop']('ex1', 5)`,
      `with ({}) { kovo.bindFromHop('ex1', 5) }`,
    ]
    for (const script of scripts) assert.deepEqual(findings(script), [], script)
  })
})

/** The `KovoMintCatalog` interface of the rendered `kovo.d.ts`: kind -> its `opts` type node. */
function mintCatalogOpts(): Map<string, ts.TypeNode> {
  const sf = ts.createSourceFile('kovo.d.ts', renderKovoSdkDts(), ts.ScriptTarget.Latest, true)
  const out = new Map<string, ts.TypeNode>()
  const visit = (node: ts.Node): void => {
    if (ts.isInterfaceDeclaration(node) && node.name.text === 'KovoMintCatalog') {
      for (const m of node.members) {
        if (!ts.isPropertySignature(m) || m.type === undefined || !ts.isTypeLiteralNode(m.type))
          continue
        const opts = m.type.members.find(
          p => ts.isPropertySignature(p) && ts.isIdentifier(p.name) && p.name.text === 'opts',
        )
        if (opts && ts.isPropertySignature(opts) && opts.type && ts.isIdentifier(m.name))
          out.set(m.name.text, opts.type)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

describe('kovo.d.ts mint catalog parity with SDK_MINT_SPECS', () => {
  it('kinds, option keys and formats match exactly', () => {
    const catalog = mintCatalogOpts()
    assert.deepEqual([...catalog.keys()].sort(), Object.keys(SDK_MINT_SPECS).sort())
    for (const [kind, spec] of Object.entries(SDK_MINT_SPECS)) {
      const opts = catalog.get(kind)!
      const props = ts.isTypeLiteralNode(opts) ? opts.members.filter(ts.isPropertySignature) : []
      const keys = props.map(p => (ts.isIdentifier(p.name) ? p.name.text : '?'))
      assert.deepEqual(keys.sort(), [...spec.optionKeys].sort(), `${kind} option keys`)
      const format = props.find(p => ts.isIdentifier(p.name) && p.name.text === 'format')?.type
      const formats =
        format === undefined
          ? []
          : (ts.isUnionTypeNode(format) ? format.types : [format]).flatMap(t =>
              ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal) ? [t.literal.text] : ['?'],
            )
      assert.deepEqual(formats.sort(), [...spec.formats].sort(), `${kind} formats`)
    }
  })
})
