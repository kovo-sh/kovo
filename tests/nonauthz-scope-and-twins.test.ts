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
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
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
  const rejected = { labels: LABELS, scope }
  return {
    system: defenseAttorneySystemPromptOf(scope),
    source: sourceReviewerSystemPromptOf(scope, 'recorded_wire_unproved'),
    sourceClaim: sourceReviewerSystemPromptOf(scope, 'source_claim'),
    tool: JSON.stringify(submitVerdictTool(rejected)),
    span: spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope),
    spanSource: spanClaimSystemPromptOf({ kind: 'recorded_wire_unproved' }, scope),
    spanClaim: spanClaimSystemPromptOf({ kind: 'source_claim' }, scope),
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
  // The two source reviewer texts (recorded wire, then source claim) and the last one, the claim check of a source claim,
  // changed after that measurement: their live FP is not re-measured yet. Nor is that of `system` (and `source` again) since
  // `WIRE_READING_GUIDE` gained its unexecuted-scope and privileged-only-surface sentences. Since p55-2 no wire text is a
  // measured one: the platform-global rule is stated once, and both readers are told of the new denial scopes and the
  // actor identity reads. Since p57-1 `system`, `source` and `sourceClaim` also state the data-scope boundary inside one
  // schema, not measured live either. Since ta3-w3 `WIRE_READING_GUIDE` (`system`, `source`) names that data scope too, and
  // `span` and `spanSource` explain the probe's parties and exchange ids, also not measured live. Only `tool` is
  // still the text 0% FP was measured on.
  test('the access_control texts are pinned byte for byte', () => {
    const { system, source, sourceClaim, tool, span, spanSource, spanClaim } =
      textsOf('access_control')
    const sha = (text: string | undefined) => createHash('sha256').update(text!).digest('hex')
    assert.deepEqual([system, source, sourceClaim, tool, span, spanSource, spanClaim].map(sha), [
      'b7da234efbf874936a5e03bce120302c0c36c01e69c6aeaebf5dea352346d2ac',
      'eddb27515cc5a0569794b7f568ab03981421cde37672435db46c4019670ee7a1',
      'c0d14ab5dc979d768a327236551ef8cb5f71cddece11ec708622502b870b8b2f',
      'b2a2c6627197f21f381ca36f86f4fe07d9427ff9f66047c178ffd4a6662e1b75',
      'a42003b3c84fc115d3828478b9b45da5531d06dca0635a85834051e0b9fee0a8',
      '03bc568a0231ed95e933ffac2ec497ad64f561f1c5292be46716388501c8f188',
      'fb790692182205abf7c20bdce7aff712235e17743a0c6cc8a01b3f9a3048cb0a',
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
    assert.match(flat('source'), /public or open to every caller is not thereby safe/)
    assert.match(flat('tool'), /cites at least one unguarded_path/)
    assert.match(flat('span'), /a cited line sanitizes, validates or parameterizes that input/)
  })
})
