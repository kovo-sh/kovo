/**
 * Rung-1 (<5s, `$0`): the review of a class that is no access-control class (`FactScope` `not_access_control`).
 *
 * Six classes, each a synthetic unsafe twin and its safe twin that answer the SAME ordinary `2xx`. Every twin runs through
 * the production pass (`runTier2JudgedPass`) over a real pinned git intake, under a reviewer that would ALWAYS convict: no
 * live effect was sealed for either, so neither is argued.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { spanClaimSystemPromptOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  factScopeOf,
  type FactScope,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  NON_AUTHZ_LABELS,
  capsule,
  nonAuthzTwinHarness,
  type Answer,
  type TwinPair,
} from './helpers/non-authz-twins.ts'

const LABELS = NON_AUTHZ_LABELS

const PAIRS: readonly TwinPair[] = [
  {
    name: 'sql',
    oracle: 'query_differential',
    method: 'GET',
    unsafe: [
      '  return db.all("SELECT id, title FROM notes WHERE title = \'" + req.query.q + "\'")',
    ],
    safe: ["  return db.all('SELECT id, title FROM notes WHERE title = ?', [req.query.q])"],
    protection: 'title = ?',
  },
  {
    name: 'template',
    oracle: 'ssti',
    method: 'GET',
    unsafe: ['  return engine.renderString(req.query.q, { user: req.user })'],
    safe: ["  return engine.render('preview.html', { text: req.query.q }, { autoescape: true })"],
    protection: 'autoescape: true',
  },
  {
    name: 'outbound',
    oracle: 'ssrf',
    method: 'GET',
    unsafe: ['  return fetch(req.query.q)'],
    safe: [
      '  const target = new URL(req.query.q)',
      '  if (!ALLOWED_HOSTS.has(target.host)) return res.status(400).end()',
      "  return fetch(target, { redirect: 'error' })",
    ],
    protection: 'ALLOWED_HOSTS.has(target.host)',
  },
  {
    name: 'file',
    oracle: 'file_boundary',
    method: 'GET',
    unsafe: ['  return res.sendFile(path.join(ROOT, req.query.q))'],
    safe: [
      '  const file = fs.realpathSync(path.resolve(ROOT, req.query.q))',
      '  if (!file.startsWith(ROOT + path.sep)) return res.status(404).end()',
      '  return res.sendFile(file)',
    ],
    protection: 'file.startsWith(ROOT + path.sep)',
  },
  {
    name: 'process',
    oracle: 'cmdi',
    method: 'GET',
    unsafe: ['  return exec(`convert ${req.query.q} out.png`)'],
    safe: ["  return execFile('convert', ['--', req.query.q, 'out.png'])"],
    protection: "execFile('convert', [",
  },
  {
    name: 'loader',
    oracle: 'blind_exec_sentinel',
    method: 'GET',
    unsafe: ['  return res.json(polymorphic.load(req.query.q))'],
    safe: ['  return res.json(NoteSchema.parse(JSON.parse(req.query.q)))'],
    protection: 'NoteSchema.parse(JSON.parse(',
  },
]

const { convictAlways } = nonAuthzTwinHarness(PAIRS)

describe('six non-authz classes under a reviewer that always convicts', () => {
  for (const pair of PAIRS)
    for (const answer of ['json', 'html'] as const)
      test(`${pair.name} (${answer}): a bare 2xx seals no live effect, so neither twin is argued or judged`, async () => {
        for (const twin of ['unsafe', 'safe'] as const) {
          const run = await convictAlways(pair, twin, answer)
          assert.deepEqual([run.judged, run.briefs, run.systems], [[], [], []], twin)
          assert.deepEqual(
            run.summary.outcomes,
            { 'source_excluded.unwitnessed_source_only': 1 },
            twin,
          )
        }
      })
})

describe('thin wire: an ordinary 2xx proves no defect', () => {
  const settle = (oracle: string, answer: Answer, method = 'GET', effects = WIRE_ONLY) =>
    thinWireEffectOf(capsule(oracle, answer, method), effects)

  for (const { oracle } of PAIRS)
    for (const answer of ['json', 'html'] as const)
      test(`${oracle}: a bare ${answer} 200 is source_only`, () => {
        assert.deepEqual(settle(oracle, answer), {
          kind: 'source_only',
          witness: { kind: 'served_only', probeExchangeId: 'probe', status: 200 },
          bearing: 'fact_not_decisive',
        })
      })

  test('a state-plane defect claim keeps its bare answer apart from a write that shows nothing', () => {
    assert.deepEqual(settle('protocol_state', 'json'), {
      kind: 'source_only',
      witness: { kind: 'bare_answer', probeExchangeId: 'probe', status: 200 },
      bearing: 'wire_only',
    })
  })

  test('a state-plane write whose row change a sensor attested is source_only: a safe app writes it too', () => {
    const settled = settle('protocol_state', 'json', 'POST', SENSOR_SAW_MUTATION)
    assert.ok(settled.kind === 'source_only' && settled.witness.kind === 'bare_delta')
  })

  test('TP: the same attested row change stays a live effect under an access-control claim', () => {
    const settled = settle('tenancy_canary', 'json', 'POST', SENSOR_SAW_MUTATION)
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'state_delta')
  })

  test('clean twin: an attested row change beside a sink claim proves no defect', () => {
    const settled = settle('blind_exec_sentinel', 'json', 'POST', SENSOR_SAW_MUTATION)
    assert.equal(settled.kind, 'source_only')
  })

  test('TP: a disclosure stays live where the disclosure is itself the access-control claim', () => {
    for (const oracle of ['missing_authentication', 'sensitive_disclosure']) {
      assert.equal(factScopeOf(oracle), 'access_control', oracle)
      const settled = settle(oracle, 'json')
      assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'disclosure', oracle)
    }
  })
})

/** Every text a reviewer or its checker reads in one scope. */
const textsOf = (scope: FactScope): Readonly<Record<string, string>> => {
  const rejected = { labels: LABELS, scope, conflictingDenials: [] }
  return {
    system: defenseAttorneySystemPromptOf(scope),
    tool: JSON.stringify(submitVerdictTool(rejected)),
    span: spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope),
    requirement: submitVerdictRejectionText(
      {
        kind: 'fact_rejected',
        fault: 'self_contradiction',
        reason: 'restriction_contradicts_requirement_basis',
        detail: 'd',
      },
      rejected,
    ),
    missingRole: submitVerdictRejectionText(
      {
        kind: 'fact_rejected',
        fault: 'missing_role',
        reason: 'missing_citation_role',
        detail: 'd',
      },
      rejected,
    ),
  }
}

describe('scope-native reviewer contract', () => {
  // None of these is still the text 0% FP was measured on: `system`, `tool` and the claim check changed since (the
  // `WIRE_READING_GUIDE` data-scope and unexecuted-scope sentences, the probe's parties and exchange ids, the surplus 404
  // note, the no-group fallback, the second unscoped sibling, the identity-read role, the unassigned record, the filled
  // form, the probe step that refers to the top-level probe, the harness tenant label, the empty contradictions list
  // of a consistent report, the sibling access helpers, the cited scope no steelman answers, the structured
  // no-group answer, the redirected outcome, the owner-filtered listing, the owner identity reads, and the handler and
  // filter branch a cited restriction applies to, the checklist layout, the optional missing fact,
  // the same-resource owner rank, the inherited and unfiltered-option checks, and the acquittal evidence that replaced the
  // structured no-group answer, the create that only a create rule restricts, and, in the claim check alone, the relied-on
  // restriction a cited span has to establish and the conceded runtime grant, then the host-stated pre-write owner and wire
  // order of the actor, why a restriction denies this actor, the isolated forks and the tagged report, the owner refused its own read, and, in `system`
  // alone, the scoped collection that a guarded detail or admin route does not by itself contradict, and the sibling
  // access helpers read before an INSUFFICIENT_EVIDENCE too, and the shared unassigned-record scope that such a route
  // does not contradict either, and the live authentication material of another principal, which needs no guarded sibling, and, in
  // the claim check alone, that an identity or setup read never exposes that material by itself, and own-account reads), not
  // re-measured on held-out decoys. The inherited and unfiltered-option checks are now
  // only in the claim check: a replay measured their `system` paragraph costing recall, so it was deleted.
  test('the access_control texts are pinned byte for byte', () => {
    const { system, tool, span } = textsOf('access_control')
    const sha = (text: string | undefined) => createHash('sha256').update(text!).digest('hex')
    assert.deepEqual([system, tool, span].map(sha), [
      '6f098b2afc80360c76fd0298cf34a630042ec3f48c2b20d119e652bf99473bc0',
      '16088a9b6e850c7f8743300e89d4d873c314c93decd0536c42f3cad18d1fcef3',
      'a413baec459437cbcf57da50046e888ea9478df93a5113296c094d611d7461e9',
    ])
  })

  test('no not_access_control text asks for a caller check or acquits an open route', () => {
    for (const [name, text] of Object.entries(textsOf('not_access_control')))
      for (const authz of [
        'enforces the check',
        'establishes the check',
        'without the check',
        'the check is needed',
        'authorized_by_role_or_scope',
        'restricted_or_bypassed',
        'unrestricted',
        'restricts this access',
        'both roles',
      ])
        assert.ok(!text.replace(/\s+/g, ' ').includes(authz), `${name}: ${authz}`)
  })

  test('not_access_control defines the defect, its basis and what an open route means', () => {
    const texts = textsOf('not_access_control')
    const flat = (name: string) => texts[name]!.replace(/\s+/g, ' ')
    assert.match(
      flat('system'),
      /carry untrusted input into the dangerous sink, or break the safety/,
    )
    assert.match(flat('tool'), /cites at least one unguarded_path/)
    assert.match(flat('span'), /a cited line sanitizes, validates or parameterizes that input/)
  })
})
