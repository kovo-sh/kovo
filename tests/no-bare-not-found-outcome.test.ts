/**
 * scripts/static-invariants/no-bare-not-found-outcome.mts (c60-481b8fb72b, widened by QA-5A51-A c60-d2fd53434a): the
 * decoded refusal outcomes (`denied` / `not_found` / `unauthenticated` / `forbidden`) are read only through the
 * fact-graph predicates module (credit: `isRefusalOutcome` / `isAuthDenied` / `isNotFoundOutcome`; veto / gate:
 * `decodesRefusal` / `decodesDenied` / `decodesNotFound`), and a transcript fold's `.kind` never as a bare refusal.
 * Fixtures over a temp tree (violating fails, clean passes), shapes one by one, and the real runner over this checkout.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  type FixtureFiles,
  runInvariants,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-bare-not-found-outcome.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORACLE = 'src/server/kernel/oracles/readback.ts'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles) {
  const root = mkdtempSync(join(tmpdir(), 'no-bare-not-found-outcome-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

test('the violating fixture names every bare read by file and line; the clean fixture passes', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]),
    [
      `${ORACLE}:1`,
      `${ORACLE}:2`,
      `${ORACLE}:5`,
      `${ORACLE}:9`,
      `${ORACLE}:10`,
      `${ORACLE}:11`,
      `${ORACLE}:14`,
      `${ORACLE}:17`,
      `${ORACLE}:19`,
    ],
  )
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('each bare read shape is caught on its own', t => {
  for (const body of [
    "export const a = f => f.semanticOutcome === 'not_found'",
    "export const a = f => f.semanticOutcome == 'not_found'",
    "export const a = f => f.semanticOutcome !== 'not_found'",
    "export const a = f => f['semanticOutcome'] === 'not_found'",
    "export const a = f => f!.semanticOutcome === ('not_found')",
    "export const a = ({ semanticOutcome }) => semanticOutcome === 'not_found'",
    'export const a = f => `not_found` === f.semanticOutcome',
    "export const a = f => {\n  switch (f.semanticOutcome) {\n    case 'not_found':\n      return 1\n  }\n}",
    "export const a = f => f.semanticOutcome === 'denied'",
    "export const a = f => f.semanticOutcome !== 'denied'",
    "export const a = f => 'unauthenticated' === f.semanticOutcome",
    "export const a = f => f?.semanticOutcome === 'forbidden'",
    "export const a = f => {\n  switch (f.semanticOutcome) {\n    case 'denied':\n      return 1\n  }\n}",
    "export const a = e => foldTranscriptEntryOutcome(e).kind === 'unauthenticated'",
    "export const a = e => 'forbidden' !== foldTranscriptEntryOutcome(e, req).kind",
    "export const a = e => (foldTranscriptEntryOutcome(e)).kind === 'not_found'",
    'export const a = e => classOf(foldTranscriptEntryOutcome(e).kind)',
    'export const a = e => {\n  switch (foldTranscriptEntryOutcome(e).kind) {\n    case "ok":\n      return 1\n  }\n}',
  ]) {
    assert.equal(check(t, { [ORACLE]: `${body}\n` }).length, 1, body)
  }
})

test('QA-4F35-A: each negated refusal predicate and local fold-kind read is caught on its own', t => {
  for (const body of [
    'export const a = f => !isDeniedOrNotFoundFact(f)',
    'export const a = f => !decodesRefusal(f)',
    'export const a = f => !decodesDenied(f)',
    'export const a = f => !decodesNotFound(f)',
    'export const a = f => !isRefusalOutcome(f)',
    'export const a = f => !isNotFoundOutcome(f)',
    'export const a = f => !(isDeniedOrNotFoundFact(f))',
    'export const a = f => !TV.isDeniedOrNotFoundFact(f)',
    'export const a = f => !(isDeniedOrNotFoundFact as (x: unknown) => boolean)(f)',
    'export const a = f => isDeniedOrNotFoundFact(f) === false',
    'export const a = f => false == decodesRefusal(f)',
    'export const a = f => isRefusalOutcome(f) !== true',
    'export const a = xs => xs.filter(f => ok(f) && !isDeniedOrNotFoundFact(f))',
    "export const a = e => {\n  const o = foldTranscriptEntryOutcome(e)\n  return o.kind === 'not_found'\n}",
    "export const a = (e, c) => {\n  const o = c ? foldTranscriptEntryOutcome(e) : foldStatus(1)\n  return o.kind === 'forbidden'\n}",
    'export const a = e => {\n  const o = foldTranscriptEntryOutcome(e)!\n  return classOf(o.kind)\n}',
    'export const a = e => {\n  const o = foldTranscriptEntryOutcome(e)\n  switch (o.kind) {\n    case "ok":\n      return 1\n  }\n}',
    'export const a = e => {\n  const { kind } = foldTranscriptEntryOutcome(e)\n  return kind\n}',
  ]) {
    assert.equal(check(t, { [ORACLE]: `${body}\n` }).length, 1, body)
  }
})

test('QA-4F35-A: positive refusal reads, the served-record readings and unrelated locals stay legal', t => {
  assert.deepEqual(
    check(t, {
      [ORACLE]: [
        'export const a = f => isDeniedOrNotFoundFact(f) || decodesRefusal(f)',
        'export const b = f => servedRecord(f) && !servedWithoutRefusal(f) && !mayHaveLanded(f)',
        'export const c = f => isDeniedOrNotFoundFact(f) === true',
        'export const d = f => !isAuthDenied(f)',
        'export const e = x => {',
        '  const o = foldTranscriptEntryOutcome(x)',
        "  return o.kind === 'redirect' || o.kind !== 'ok' || outcomeIsNotFound(o) || o.gone",
        '}',
        'export const g = x => {',
        "  const o = { kind: 'not_found' }",
        "  return o.kind === 'not_found'",
        '}',
        'export const h = x => {',
        '  if (x) {',
        '    const o = foldTranscriptEntryOutcome(x)',
        '    return outcomeIsOk(o)',
        '  }',
        '  const o = classify(x)',
        "  return o.kind === 'forbidden'",
        '}',
        'export const k = x => {',
        '  const o = foldTranscriptEntryOutcome(x)',
        "  const inner = (o: { kind: string }) => o.kind === 'denied'",
        '  {',
        '    const o = classify(x)',
        "    if (o.kind === 'forbidden') return inner(o)",
        '  }',
        '  return outcomeIsOk(o)',
        '}',
        '',
      ].join('\n'),
    }),
    [],
  )
})

test('QA-7D42-A: each credit-polarity served reading inside a veto scope is caught on its own', t => {
  for (const body of [
    'export function tookGrantEffect(p, arm) {\n  return served(p, arm)\n}',
    'export function tenancyVisibilityGateMiss(p, r) {\n  const own = arm => !anon(arm) && served(p, arm)\n  return own(r)\n}',
    'export function handleFlows(p, r) {\n  const servedOutsiders = r.round.filter(arm => served(p, arm))\n  return servedOutsiders\n}',
    "export function wireVeto(p, x) {\n  return foldSealedOutcome(p.view, x.ref).kind === 'ok'\n}",
    "export function wireVeto(p, x) {\n  const o = foldSealedOutcome(p.view, x.ref)\n  return 'ok' !== o.kind\n}",
    'export const runVetoes = f => servedWithoutRefusal(f)',
    'export const attackerAlreadyEntitled = f => TV.servedRecord(f)',
    'export const scope_gate = f => servedRecord(f)',
    "export const isEntitled = (p, a) => outcomeAdmits(foldSealedOutcome(p.view, a.ref), 'ok', 'credit')",
  ]) {
    assert.equal(check(t, { [ORACLE]: `${body}\n` }).length, 1, body)
  }
})

test('QA-7D42-A: veto-polarity reads, credit reads outside veto scopes, and credit-premise gates stay legal', t => {
  const premise = 'src/server/kernel/causal/adapters/temporal-revocation-adapter.ts'
  const frozen = 'src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
  const unfrozen = 'src/server/kernel/oracles/legacy-scope.ts'
  const vetoCredit = 'export function causalVeto(f) {\n  return !servedRecord(f)\n}\n'
  assert.deepEqual(
    check(t, {
      [ORACLE]: [
        'export const tookGrantEffect = (p, arm) => sealedMayHaveLanded(p, arm)',
        "export const wireVeto = (p, x) => outcomeAdmits(foldSealedOutcome(p.view, x.ref), 'ok', 'veto')",
        "export const deleteCreate = (p, arm) => served(p, arm) && foldSealedOutcome(p.view, arm.ref).kind === 'ok'",
        "export const aggregateGateway = o => o.kind === 'ok'",
        "export const kindVeto = (p, x) => foldSealedOutcome(p.view, x.ref).kind === 'denied'",
        '',
      ].join('\n'),
      [premise]:
        "function anonControlGate(p, a) {\n  return foldSealedOutcome(p.view, a.ref).kind !== 'ok'\n}\n",
      'src/server/kernel/support/typed-outcome.ts':
        "export function sealedPartialOkVeto(p, a) {\n  return foldSealedOutcome(p.view, a.ref).kind === 'ok'\n}\n",
      [frozen]: vetoCredit,
    }),
    [],
  )
  assert.equal(
    check(t, { [unfrozen]: vetoCredit }).length,
    1,
    'outside the inline legacy baseline, the same read is flagged',
  )
})

test('the predicates module may negate its own refusal predicates', t => {
  assert.deepEqual(
    check(t, { [PREDICATES]: 'export const served = f => !isDeniedOrNotFoundFact(f)\n' }),
    [],
  )
})

test('the predicates module, other members and other literals are legal', t => {
  assert.deepEqual(
    check(t, {
      [PREDICATES]: "export const m = f => f.semanticOutcome === 'not_found'\n",
      [ORACLE]: [
        "export const a = f => f.semanticOutcome === 'ok'",
        "export const a2 = f => f.semanticOutcome !== 'invalid'",
        "export const b = f => f.outcome.kind === 'not_found'",
        "export const b2 = e => foldTranscriptEntryOutcome(e).kind === 'redirect'",
        "export const b3 = e => foldOutcome(e).kind === 'forbidden'",
        "export const c = (o: string) => o === 'not_found'",
        "// f.semanticOutcome === 'not_found'",
        '',
      ].join('\n'),
      'src/server/protocol/codecs/rest.md': "f.semanticOutcome === 'not_found'\n",
    }),
    [],
  )
})

test('the predicates and typed-outcome modules may read a transcript fold kind', t => {
  const read = "export const k = e => foldTranscriptEntryOutcome(e).kind === 'forbidden'\n"
  assert.deepEqual(
    check(t, { [PREDICATES]: read, 'src/server/kernel/support/typed-outcome.ts': read }),
    [],
  )
})

test('the same bare read outside the kernel is flagged too', t => {
  const v = check(t, {
    'src/server/retest-health.ts': "export const a = f => f.semanticOutcome === 'not_found'\n",
  })
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]),
    ['src/server/retest-health.ts:1'],
  )
})

test('the checkout holds the rule', () => {
  const report = runInvariants([invariant], createRepoContext(ROOT))
  assert.deepEqual(report.rules[0]!.violations, [])
})

test('a let / var / reassigned fold local, an import alias and a member-qualified fold call are caught', t => {
  for (const body of [
    "export const a = e => {\n  let o = foldTranscriptEntryOutcome(e)\n  return o.kind === 'not_found'\n}",
    "export const a = e => {\n  var o = foldTranscriptEntryOutcome(e)\n  return o.kind === 'denied'\n}",
    "export const a = e => {\n  let o\n  o = foldTranscriptEntryOutcome(e)\n  return o.kind === 'forbidden'\n}",
    "import { foldTranscriptEntryOutcome as fold } from './x.ts'\nexport const a = e => fold(e).kind === 'not_found'",
    "import { foldTranscriptEntryOutcome as fold } from './x.ts'\nexport const a = e => {\n  const o = fold(e)\n  return classOf(o.kind)\n}",
    "import * as ns from './x.ts'\nexport const a = e => ns.foldTranscriptEntryOutcome(e).kind === 'unauthenticated'",
  ]) {
    assert.equal(check(t, { [ORACLE]: `${body}\n` }).length, 1, body)
  }
  assert.deepEqual(
    check(t, {
      [ORACLE]:
        "import { foldTranscriptEntryOutcome as fold } from './x.ts'\n" +
        "export const a = e => {\n  let o = classify(e)\n  o = other(e)\n  return fold(e).kind === 'redirect' || o.kind === 'denied'\n}\n",
    }),
    [],
  )
})
