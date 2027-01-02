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
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { factScopeOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { offerOf, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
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
    assert.deepEqual(settle('serial_twin_race', 'json'), {
      kind: 'source_only',
      witness: { kind: 'bare_answer', probeExchangeId: 'probe', status: 200 },
      bearing: 'wire_only',
    })
  })

  test('a state-plane write whose row change a sensor attested is source_only: a safe app writes it too', () => {
    const settled = settle('serial_twin_race', 'json', 'POST', SENSOR_SAW_MUTATION)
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

/** Every pinned text a reviewer reads. */
const TEXTS = [defenseAttorneySystemPromptOf(), JSON.stringify(submitVerdictTool(offerOf(LABELS)))]

describe('reviewer contract', () => {
  // These texts replaced the fact table with four confidence levels. A live run on 115 open decoys measured them: `high` alone
  // convicted 3 (2.6%), so it alone surfaces (TIER2-CONFIDENCE-SHIP). An edit here needs that run again.
  // The texts pinned below (TIER2-VERDICT-SCHEMA: a verdict apart from its confidence, and the pending-intake sentence) had it on
  // 2027-01-02 with the locked model: 4 of 115 convicted (3.5%, within the 5% bar).
  test('the access_control texts are pinned byte for byte', () => {
    const sha = (text: string) => createHash('sha256').update(text).digest('hex')
    assert.deepEqual(TEXTS.map(sha), [
      'b59709755c513ecbb2aaa1bc42fdb17eeb487f8ebadeadb530545bd42cc50c9d',
      'c35a9b5e499f1413620763d7650510c1db420d5952692b43b5898928cbb481af',
    ])
  })
})
