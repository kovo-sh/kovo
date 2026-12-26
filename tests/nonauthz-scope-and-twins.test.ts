/**
 * Rung-1 (<5s, `$0`): the review of a class that is no access-control class (`FactScope` `not_access_control`).
 *
 * Six classes, each a synthetic TP twin and its clean twin that answer the SAME ordinary `2xx`. Every twin runs through the
 * production pass (`runTier2JudgedPass`: thin wire, intake, brief, decode, `git show` spans, live span-claim binder, both
 * mints) over a real pinned git intake, under a reviewer that ALWAYS convicts and cites the whole handler. Only the two
 * model edges are scripted: that reviewer, and the span-claim model, which reports a contradiction exactly when the prompt
 * it is handed shows the clean twin's protective line in the cited bytes.
 *
 * Not measured here: a reviewer whose citation leaves the protection out, with a span-claim model that agrees. That is a
 * model error by construction, and only a live eval can measure it.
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
    for (const answer of ['json', 'html'] as const) {
      test(`${pair.name} TP twin (${answer}): source-evidenced, never judged on a bare 2xx`, async () => {
        const run = await convictAlways(pair, 'unsafe', answer)
        assert.deepEqual(run.judged, [])
        assert.deepEqual(run.sourceEvidenced, [pair.oracle], JSON.stringify(run.summary.outcomes))
        assert.equal(
          run.briefs[0]!.system,
          sourceReviewerSystemPromptOf('not_access_control', 'recorded_wire_unproved'),
        )
        assert.deepEqual(run.systems, [
          spanClaimSystemPromptOf({ kind: 'recorded_wire_unproved' }, 'not_access_control'),
        ])
      })

      test(`${pair.name} clean twin (${answer}): 0 FP in either tier`, async () => {
        const run = await convictAlways(pair, 'safe', answer)
        assert.deepEqual([run.judged, run.sourceEvidenced], [[], []])
        assert.deepEqual(run.summary.outcomes, { 'source_abstain.span_claim_mismatch': 1 })
      })
    }

  test('none_found and text-only bases never convict, on either twin', async () => {
    for (const twin of ['unsafe', 'safe'] as const)
      for (const basis of ['none_found', 'non_executable_text_only']) {
        const run = await convictAlways(PAIRS[0]!, twin, 'json', basis)
        assert.deepEqual([run.judged, run.sourceEvidenced, run.systems], [[], [], []], basis)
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
  // `WIRE_READING_GUIDE` gained its unexecuted-scope and privileged-only-surface sentences.
  test('the access_control texts are pinned byte for byte; sealed-effect texts are the ones 0% FP was measured on', () => {
    const { system, source, sourceClaim, tool, span, spanSource, spanClaim } =
      textsOf('access_control')
    const sha = (text: string | undefined) => createHash('sha256').update(text!).digest('hex')
    assert.deepEqual([system, source, sourceClaim, tool, span, spanSource, spanClaim].map(sha), [
      '16a697fbe5024b68a93d7db267a88eb1043ac230aa0419e8bbf91a12524ebc52',
      '825bed0943acdbfb66265911c506fa4d20d12e95e98d39d0a77fc3478938c42d',
      'f8b28cdd676e7e404d1ef14b2c0794726ae861718c155d65d9ef8ec5fc5c495e',
      'b2a2c6627197f21f381ca36f86f4fe07d9427ff9f66047c178ffd4a6662e1b75',
      '96bf8db4b76b48a6771911fb7222da913e77bd361b232b48abb3da1276c84e58',
      '054125434295cdd0228c192e182e1d56838fb0251b013ee59b65bb24c5ac138d',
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
