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
import { SPAN_CLAIM_SYSTEM_PROMPT } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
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

/** Every pinned text a reviewer or its checker reads. */
const TEXTS = [
  defenseAttorneySystemPromptOf(),
  JSON.stringify(submitVerdictTool(offerOf(LABELS))),
  SPAN_CLAIM_SYSTEM_PROMPT,
]

describe('reviewer contract', () => {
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
  // the claim check alone, that an identity or setup read never exposes that material by itself, and own-account reads, and,
  // in `system` alone, the explicitly open branch that impact, data scope and open reads honor, and the sibling filter the
  // actor can clear, which restricts nobody, and the stored script the host saw run in another user's browser, which
  // all three texts now name with its own basis, and, in `system` alone, the write sent without credentials that changed
  // what a signed-in persona reads, the read sent without credentials of a record refused elsewhere, and an actor's own
  // sign-in answer, and, in the tool, the bases another premise alone offers, which left it, and, in the claim check
  // alone, the mail or webhook the probe caused, which the case file already stated, and, in the prompts, that leave to call
  // an operation is not leave to set a withheld field, and that an equivalent anonymous read makes the data public, and, in
  // `system` and the tool, what the check an acquittal cites as its grant decides, and, in all three, that a grant over live
  // authority has to cover its target and any tier it grants, and the privilege an actor raises on its own record, which
  // owning that record does not excuse, and, in the prompts, the create rule a request gets past, and the shared tenant
  // that is no grant over live authority, and, in `system` and the tool, the entity a conviction under (a) to (c)
  // states), not
  // re-measured on held-out decoys. The data class a conviction may state, in `system` and the tool, had one live run over
  // 14 held-out decoys: no false positive, but too few to settle the rate. The policy text an acquittal may rest on, in
  // `system` and the tool alone, has had no live run yet: it is held for one before it merges. So is the minted credential, in
  // `system` and the claim check alone: whose request minted the probe's token and what limits it. The privilege ceiling an
  // acquittal may state as its grant, in the tool alone, has no live decoy run recorded either. The inherited and
  // unfiltered-option checks are now only in the claim check: a replay measured their `system` paragraph costing recall, so it was deleted.
  // The class of the cited defect a conviction may name, in `system` and the tool, had 12 live decoy reviews: no false positive,
  // but too few to settle the rate. The credential minted above the actor's own tier, and the token an unguarded read handed the
  // actor, which is no grant, in `system` and the claim check alone, have had no live run yet: they are held for one before they merge.
  // The same holds for the kind of a missing fact, in the tool, and the omitted exchanges a reviewer read, in the claim check,
  // and for the recorded response type that the claim check's PROBE guide names: no rule of that text changed with it.
  // So does the explicit exemption or open mode that runs before the cited restriction, in `system` and the claim check.
  // So is the inline upload of the stored-script rule, in `system` and the claim check alone. The hashes below pin both
  // rules combined: that combined text awaits its live decoy run, and is held for it before it merges.
  // So is the credential literal shipped in production source, which is no grant, in all three texts.
  test('the access_control texts are pinned byte for byte', () => {
    const sha = (text: string) => createHash('sha256').update(text).digest('hex')
    assert.deepEqual(TEXTS.map(sha), [
      '49dd6b13590a0ef8ab51dd70c3c145e6fc302e0d870c943561f326bc5d34a092',
      'b1ebbde3aa36e611ce784b7c12911193693811dbccd4dc6c1d79545217c7a981',
      'ca1a15f89de45f62d87a374d4e406184e48786985044beeeb102ab2d53a8df21',
    ])
  })
})
