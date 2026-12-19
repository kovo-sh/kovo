/**
 * Rung-1 (`<2s`, `$0`, pure): closed internal enums in the coding-prove verify layer are typed
 * `Record<Union, ...>` vocabularies with own-key membership, not literal string `Set` wordlists:
 *   - `kovo.bind` single slots, the exclusive-slot conflict rule and `guardScope` keep their exact behavior, and an
 *     inherited `Object.prototype` key (`toString`, `constructor`) is never a slot, scope or boolean-arm role tag;
 *   - boolean-operand arm role tags (`trueArm` / `true`, `falseArm` / `false`) keep excluding a tagged request from
 *     the untagged baseline fallback;
 *   - the BL heuristic scanner sees no literal wordlist `Set` left in the converted files (external vocabulary Sets —
 *     the `kovo.*` SDK member names and the OOB wire protocol set — stay `Set`s on purpose).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'
import type { BooleanOperandsMintRecord } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/search',
  pathAndQuery: '/search',
  query: {},
  rawRequestUrl: '/search',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'owner_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner-a',
  usedHandles: [],
  ...over,
})

const bind = (exchanges: RecordedProveExchange[], raw: unknown) => {
  const bindings = newProveRoundBindings()
  applyProveBindCall(bindings, exchanges, raw)
  return bindings
}
const misuse = (fn: () => unknown, re: RegExp) =>
  assert.throws(fn, (e: unknown) => e instanceof ProveSandboxApiMisuseError && re.test(e.message))

describe('kovo.bind closed slot / scope vocabularies', () => {
  it('pins the single-slot vocabulary and its declaration order (SDK typings and usage read it)', () => {
    assert.deepEqual(
      [...SINGLE_SLOTS],
      [
        'probe',
        'variant',
        'baseline',
        'benignControl',
        'unauthControl',
        'privilegedControl',
        'attackerBaseline',
        'victimSetup',
        'beforeRead',
        'afterRead',
        'readback',
        'twinRead',
        'wrongFactor',
        'capabilityDenied',
        'capabilityGranted',
        'freshState',
        'baselineReadback',
        'finalReadback',
        'controlBaselineReadback',
        'controlFinalReadback',
      ],
    )
  })

  it('binds a slot, and an inherited prototype key is an unknown key, never a slot', () => {
    const exchanges = [ex({ exchangeId: 'a' })]
    assert.equal(bind(exchanges, { probe: 'a' }).explicit, true)
    assert.equal(exchanges[0]!.roleTag, 'probe')
    for (const key of ['toString', 'constructor', 'hasOwnProperty']) {
      misuse(() => bind([ex({ exchangeId: 'a' })], { [key]: 'a' }), /unknown key/)
    }
  })

  it('an exchange holding an exclusive slot (single slot or parallel / serial) cannot be rebound', () => {
    for (const held of ['variant', 'parallel', 'serial']) {
      misuse(
        () => bind([ex({ exchangeId: 'a', roleTag: held })], { probe: 'a' }),
        /already holds slot/,
      )
    }
    // `control` and host-assigned control tags stay rebindable / restatable.
    const exchanges = [ex({ exchangeId: 'a', roleTag: 'control' })]
    bind(exchanges, { probe: 'a' })
    assert.equal(exchanges[0]!.roleTag, 'probe')
    const anon = [ex({ exchangeId: 'a', roleTag: 'anon' })]
    bind(anon, { controls: ['a'] })
    assert.equal(anon[0]!.roleTag, 'anon')
  })

  it('guardScope accepts exactly target / sibling (default target); a prototype key is refused', () => {
    assert.deepEqual(bind([], { guardAnchor: 'src/a.ts:3' }).guardAnchor, {
      anchor: 'src/a.ts:3',
      scope: 'target',
    })
    for (const scope of ['target', 'sibling'] as const) {
      assert.equal(
        bind([], { guardAnchor: 'src/a.ts:3', guardScope: scope }).guardAnchor?.scope,
        scope,
      )
    }
    for (const scope of ['toString', 'Sibling', '', 1, ['sibling']]) {
      misuse(() => bind([], { guardAnchor: 'src/a.ts:3', guardScope: scope }), /guardScope/)
    }
  })
})

describe('boolean-operand arm role tags', () => {
  const handle = (c: string) => `__KOVO_MINT_${c.repeat(16)}__`
  const rec: BooleanOperandsMintRecord = {
    challengeId: 'c-d',
    aHandle: handle('d'),
    bEqualHandle: handle('e'),
    bUnequalHandle: handle('f'),
    format: 'numeric',
    aValue: '123',
    bEqualValue: '123',
    bUnequalValue: '456',
  }
  const get = (id: string, seq: number, url: string, handles: string[], over = {}) =>
    ex({
      exchangeId: id,
      seq,
      pathAndQuery: url,
      rawRequestUrl: url,
      usedHandles: handles,
      ...over,
    })
  const t = get('t', 4, `/search?a=${rec.aHandle}&b=${rec.bEqualHandle}`, [
    rec.aHandle,
    rec.bEqualHandle,
  ])
  const f = get('f', 5, `/search?a=${rec.aHandle}&b=${rec.bUnequalHandle}`, [
    rec.aHandle,
    rec.bUnequalHandle,
  ])
  const resolveWith = (roleTag: string | undefined) =>
    resolveQueryDifferentialArms(
      [],
      [rec],
      [get('base', 1, '/search?a=1&b=1', [], roleTag === undefined ? {} : { roleTag }), t, f],
      'http://o',
    )

  it('an untagged or non-arm-tagged earlier request stands in as the baseline', () => {
    for (const roleTag of [undefined, 'constructor', 'toString', 'setup']) {
      const r = resolveWith(roleTag)
      assert.ok(r.ok, `${roleTag}: ${JSON.stringify(r)}`)
      assert.deepEqual(
        [r.baselineEx, r.trueEx, r.falseEx].map(e => e.exchangeId),
        ['base', 't', 'f'],
      )
    }
  })

  it('a request tagged with any boolean-arm role tag is never the baseline (fails closed)', () => {
    for (const roleTag of ['trueArm', 'true', 'falseArm', 'false']) {
      const r = resolveWith(roleTag)
      assert.equal(r.ok, false, roleTag)
      if (!r.ok) assert.equal(r.reasonCode, 'missing_baseline_exchange', roleTag)
    }
  })
})

describe('BL scanner: no literal wordlist Set left in the converted closed enums', () => {
  it('counts only the external-vocabulary Sets', () => {
    const counts = new Map(
      scanBlHeuristicFiles('src/server/verify/coding-prove').map(f => [f.file, f.wordlistSets]),
    )
    assert.equal(counts.get('prove-explicit-bindings.ts') ?? 0, 0)
    assert.equal(counts.get('prove-query-diff-arms.ts') ?? 0, 0)
    // OOB_CONFIRMING_PROTOCOLS: wire protocol names of collector hits (external vocabulary, exported Set API).
    assert.equal(counts.get('support/oob-custody-assembly.ts') ?? 0, 1)
    // ASYNC_KOVO_MEMBERS: `kovo.*` SDK member names (external vocabulary). Shrink-only: the
    // single-pass static preflight scan (c86 W1-C1) may lose them, never gain a wordlist Set.
    assert.ok((counts.get('prove-script-scan.ts') ?? 0) <= 2)
  })
})
