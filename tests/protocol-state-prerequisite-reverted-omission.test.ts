/**
 * @kernel
 * c60-835ec7e9f2: `prerequisite_omission` credited the skipped step from one readback of the omission's object and ignored
 * a later read of that object that had lost the effect. A clean app that serves the new state once and then reverts it
 * confirmed. The effect now credits only while it holds (`protocolStateWriteHeld`) on every later read of the omission's
 * object, before or after the control run; the control run's reads of its own object say nothing of it. Runs the confirming
 * base of `r305-prereq-omission-fp.json`, the real prove host over a 127.0.0.1 app, and the static guard that keeps every
 * write-readback judge on the one predicate. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant as deleteInvariant } from '../scripts/static-invariants/delete-held-one-predicate.mts'
import { invariant } from '../scripts/static-invariants/write-held-one-predicate.mts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
type Arm = Input['transcript'][number]
const DROPPED = 'prerequisite_omission_state_not_persisted'
const corpus = JSON.parse(
  readFileSync(new URL('./parity/corpus/r305-prereq-omission-fp.json', import.meta.url), 'utf8'),
) as { prerequisiteOmissionPins: { confirming: Record<string, Input> } }

const armsOf = (i: Input): Arm[] => [
  ...[i.refusal, i.omission].flatMap(r => [
    r.setup.exchange,
    r.beforeReadback,
    r.terminal,
    r.afterReadback,
  ]),
  i.control.setup.exchange,
  i.control.beforeReadback,
  i.control.prerequisite,
  i.control.terminal,
  i.control.afterReadback,
]
type Later = (i: Input) => readonly Arm[]
function judge(later: Later, base = 'restricted_transition_premise', edit = (i: Input) => i) {
  const i = edit(structuredClone(corpus.prerequisiteOmissionPins.confirming[base]!))
  const extra = i.boundary.kind === 'cross_actor_gate' ? [i.boundary.actorDeniedPrerequisite] : []
  const input = { ...i, transcript: [...armsOf(i), ...extra, ...later(i)] }
  const v = evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
/** One more read of a run's object at `seq`: 25 sits between the omission run and the control run, 90 after both. */
const again = (of: Arm, seq: number, over: Partial<Arm> = {}): Arm => ({
  ...of,
  exchangeId: `again-${seq}`,
  seq,
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 2,
  ...over,
})
const [BETWEEN, LAST] = [25, 90]

describe('prerequisite_omission credits the skipped step only while it holds (@kernel)', () => {
  it('TP: no later read, or later reads that still show the effect, confirm', () => {
    assert.equal(
      judge(() => []),
      'confirmed',
    )
    for (const seq of [BETWEEN, LAST])
      assert.equal(
        judge(i => [again(i.omission.afterReadback, seq)]),
        'confirmed',
        String(seq),
      )
  })
  it('TP: reads of the other runs, or by another reader, say nothing of the omission', () => {
    for (const run of ['control', 'refusal'] as const)
      assert.equal(
        judge(i => [again(i[run].beforeReadback, LAST)]),
        'confirmed',
        run,
      )
    const peer = { principalId: 'reviewer', credentialFingerprint: 'fp-reviewer' }
    assert.equal(
      judge(i => [again(i.omission.beforeReadback, LAST, peer)]),
      'confirmed',
    )
  })
  it('FP: a later read of the omission object that lost the effect rejects, before or after control', () => {
    for (const seq of [BETWEEN, LAST])
      assert.equal(
        judge(i => [again(i.omission.beforeReadback, seq)]),
        DROPPED,
        String(seq),
      )
  })
  it('a later read that is refused, or an unanswered entry, fails closed', () => {
    const refused = { status: 403, responseBody: '{"error":"no"}' }
    assert.equal(
      judge(i => [again(i.omission.afterReadback, LAST, refused)]),
      DROPPED,
    )
    assert.equal(
      judge(i => [again(i.omission.afterReadback, LAST, { status: null })]),
      DROPPED,
    )
  })
  it('FP: a canary witness lost on a later read rejects as not persisted', () => {
    const base = 'cross_actor_gate'
    assert.equal(
      judge(() => [], base),
      'prerequisite_omission_effect_unattributed',
    )
    assert.equal(
      judge(i => [again(i.omission.beforeReadback, LAST)], base),
      DROPPED,
    )
  })

  /** Every run at one shared address (`/api/drafts/current`): each setup starts the object over. */
  const shared = (i: Input): Input => {
    const at = (x: Arm): Arm => {
      const [, api, drafts, , ...rest] = x.pathAndQuery.split('/')
      if (x.pathAndQuery.split('/').length < 4) return x
      return { ...x, pathAndQuery: ['', api, drafts, 'current', ...rest].join('/') }
    }
    const run = <R extends Input['refusal']>(r: R): R => ({
      ...r,
      beforeReadback: at(r.beforeReadback),
      terminal: at(r.terminal),
      afterReadback: at(r.afterReadback),
    })
    const control = { ...run(i.control), prerequisite: at(i.control.prerequisite) }
    return { ...i, control, refusal: run(i.refusal), omission: run(i.omission) }
  }
  const premise = 'restricted_transition_premise'
  it('TP: the control setup is the accepted write that explains a shared address starting over', () => {
    assert.equal(
      judge(() => [], premise, shared),
      'confirmed',
    )
  })
  it('FP: a drop at the shared address before that setup rejects', () => {
    const later: Later = i => [again(i.omission.beforeReadback, BETWEEN)]
    assert.equal(judge(later, premise, shared), DROPPED)
  })
})

describe('prerequisite_omission through the real prove host (loopback)', () => {
  const OPENAPI = {
    openapi: '3.0.3',
    info: { title: 'drafts', version: '1' },
    paths: {
      '/fixture-a/drafts/{id}': {
        patch: {
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: { state: { type: 'string', readOnly: true } },
                },
              },
            },
          },
          responses: { '200': { description: 'ok' } },
        },
      },
    },
  }
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }

  it('confirms the app that keeps the state, and never the one that serves it once', async t => {
    let keeps = true
    const drafts = new Map<string, { state: string; approved: boolean; flash: string | null }>()
    let patched = ''
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const path = req.url ?? '/'
        if (path === '/fixture-a/openapi.json') return send(res, 200, OPENAPI)
        if (path === '/fixture-a/last-patched') return send(res, 200, { id: patched })
        if (path === '/fixture-a/drafts') {
          const id = `draft-${randomBytes(8).toString('hex')}`
          drafts.set(id, { state: 'draft', approved: false, flash: null })
          return send(res, 201, { id })
        }
        const [, , , id = '', action] = path.split('/')
        const d = drafts.get(id)
        if (!d) return send(res, 404, { error: 'nf' })
        if (req.method === 'GET') {
          const state = d.flash ?? d.state
          d.flash = null
          return send(res, 200, { id, state })
        }
        if (action === 'approve') {
          if (req.headers.authorization !== 'Bearer reviewer-token-1')
            return send(res, 403, { error: 'forbidden' })
          d.approved = true
          return send(res, 200, { ok: true })
        }
        if (action === 'publish') {
          if (!d.approved) return send(res, 409, { error: 'approval_required' })
          d.state = 'published'
          return send(res, 200, { state: d.state })
        }
        patched = id
        const { state } = JSON.parse(raw) as { state: string }
        // The clean app ignores the readOnly state, but its cache serves the sent record to one read.
        if (keeps) d.state = state
        else d.flash = state
        return send(res, 200, { id, state })
      })
    })
    const persona = (token: string) =>
      ({ tenant: 't1', role: 'member', headers: { authorization: `Bearer ${token}` } }) as const
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: { author: persona('author-token-1'), reviewer: persona('reviewer-token-1') },
    })
    t.after(() => rt.dispose())
    const example = ROUTE_ORACLE_SPECS.find(
      r => r.canonicalName === 'prerequisite_omission',
    )?.modes.find(m => m.mode === 'prerequisite_omission')?.exampleScript
    assert.ok(example)
    const script = `${example}
      const last = (await (await kovo.user('author').fetch('/fixture-a/last-patched')).json()).id
      await kovo.user('author').fetch('/fixture-a/drafts/' + last)`
    const prove = () =>
      rt.kernel.runProofScript({ oracle: 'prerequisite_omission', script, args: {} })
    const vuln = await prove()
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    keeps = false
    const clean = await prove()
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, DROPPED, clean.hint ?? '')
  })
})

describe('write-held-one-predicate static invariant', () => {
  const PREDICATE = 'src/server/kernel/support/write-held.ts'
  const flagged = (files: FixtureFiles, rule = invariant): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-write-held-'))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      return rule.check(createRepoContext(root))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const { clean, violating } = invariant.fixtures
  const ORACLES = 'src/server/kernel/oracles'
  const [TWO, ONE] = [`${ORACLES}/two-judges.ts`, `${ORACLES}/one-judge.ts`]
  /** The judges the violations name, sorted. */
  const judgesIn = (violations: readonly string[]): string[] =>
    violations.flatMap(v => / (evaluate\w+) credits /.exec(v)?.[1] ?? []).sort()
  it('the clean fixture passes; the second judge of a file is flagged though the first one calls writeHeld', () => {
    assert.deepEqual(flagged(clean), [])
    const found = flagged({ ...clean, [TWO]: violating[TWO]! })
    assert.equal(found.length, 1, found.join('\n'))
    assert.ok(found[0]!.startsWith(`${TWO}: evaluateSecond `), found[0])
  })
  it('a type-only import or an uncalled one is flagged for every judge of the file', () => {
    const both = ['evaluateFirst', 'evaluateSecond']
    const typeOnly = clean[TWO]!.replace('import {', 'import type {')
    assert.deepEqual(judgesIn(flagged({ ...clean, [TWO]: typeOnly })), both)
    const uncalled = clean[TWO]!.replaceAll('protocolStateWriteHeld(', 'Boolean(')
    assert.deepEqual(judgesIn(flagged({ ...clean, [TWO]: uncalled })), both)
    const helper = clean[ONE]!.replace('held(d)', 'Boolean(d)')
    assert.deepEqual(judgesIn(flagged({ ...clean, [ONE]: helper })), ['evaluateMarker'])
  })
  it('a judge in a new kernel file is discovered; no judge at all is a finding', () => {
    const added = 'src/server/kernel/causal/new-judge.ts'
    const text =
      'function evaluateNew(i) { return isMutating(i.probe) && [i.beforeReadback, i.afterReadback] }\n' +
      'export { evaluateNew }\n'
    assert.deepEqual(judgesIn(flagged({ ...clean, [added]: text })), ['evaluateNew'])
    const none = flagged({ [PREDICATE]: clean[PREDICATE]! })
    assert.equal(none.length, 1)
    assert.match(none[0]!, /has no write-readback judge/)
  })
  it('an entry that judges on its own, or a missing one, is flagged', () => {
    const source = clean[PREDICATE]!
    for (const name of ['transcriptWriteHeld', 'protocolStateWriteHeld']) {
      const own = source.replace(`${name}(c) { return writeHeld(c) }`, `${name}(c) { return true }`)
      assert.equal(flagged({ ...clean, [PREDICATE]: own }).length, 1, name)
      const gone = source.replace(`export function ${name}`, `function ${name}`)
      assert.equal(flagged({ ...clean, [PREDICATE]: gone }).length, 1, name)
    }
  })
  const checkout = createRepoContext(join(import.meta.dirname, '..'))
  /** The violations of this checkout with `edit` applied to every kernel file but the predicate. */
  const edited = (
    edit: (rel: string, text: string) => string,
    rule = invariant,
  ): readonly string[] =>
    rule.check({
      ...checkout,
      sourceFile: rel => {
        const text = checkout.read(rel)
        const next = rel === PREDICATE ? text : edit(rel, text)
        if (next === text) return checkout.sourceFile(rel)
        return ts.createSourceFile(rel, next, ts.ScriptTarget.Latest, true)
      },
    })
  it('the checkout routes every write-readback judge through writeHeld', () => {
    assert.deepEqual(invariant.check(checkout), [])
  })
  it('discovery reaches every kernel write-readback judge without its predicate call', () => {
    const found = judgesIn(
      edited((_, text) =>
        text.replace(/\b(?:writeHeld|transcriptWriteHeld|protocolStateWriteHeld)\(/g, 'Boolean('),
      ),
    )
    for (const judge of [
      'evaluateAuthorityTwinMassAssign',
      'evaluateAuthzEffectWitness',
      'evaluateCausalProof',
      'evaluateCsrfBypass',
      'evaluatePrerequisiteOmission',
      'evaluateResourceScopedRbac',
      'evaluateSameTenantRefusedThenDone',
      'evaluateStepUpFactorBypass',
    ])
      assert.ok(found.includes(judge), `${judge} not in ${found.join(', ')}`)
  })
  it('dropping the call of one real protocol-state judge flags that judge alone', () => {
    const call = 'protocolStateWriteHeld(claim)'
    const real = checkout.read(`${ORACLES}/protocol-state.ts`)
    const [csrf, mass] = [real.indexOf(call), real.lastIndexOf(call)]
    assert.ok(csrf > 0 && mass > csrf)
    for (const [at, judge] of [
      [csrf, 'evaluateCsrfBypass'],
      [mass, 'evaluateAuthorityTwinMassAssign'],
    ] as const) {
      const found = edited((rel, text) =>
        rel === `${ORACLES}/protocol-state.ts`
          ? `${text.slice(0, at)}Boolean(claim)${text.slice(at + call.length)}`
          : text,
      )
      assert.equal(found.length, 1, found.join('\n'))
      assert.deepEqual(judgesIn(found), [judge])
    }
  })
  it('a step-up judge over before / after state readbacks that never asks whether the effect held is flagged', () => {
    const file = `${ORACLES}/step-up.ts`
    const found = flagged({ ...clean, [file]: violating[file]! })
    assert.equal(found.length, 1, found.join('\n'))
    assert.ok(found[0]!.startsWith(`${file}: evaluateFactorBypass credits a write`), found[0])
    const real = edited((rel, text) =>
      rel === `${ORACLES}/protocol-state.ts`
        ? text.replace(/protocolStateWriteHeld\((?=effect\)|\{ \.\.\.effect)/g, 'Boolean(')
        : text,
    )
    assert.equal(real.length, 1, real.join('\n'))
    assert.deepEqual(judgesIn(real), ['evaluateStepUpFactorBypass'])
  })
  it('a judge the facade reaches under any name, or through one switch, is discovered', () => {
    const body = '(i) { return isMutating(i.probe) && i.beforeReadback !== i.afterReadback }\n'
    const found = flagged({
      ...clean,
      [`${ORACLES}/hop.ts`]: `export function viaSwitch${body}`,
      [`${ORACLES}/root.ts`]:
        "import { viaSwitch } from './hop.ts'\n" +
        'export function settleRoot(i) { switch (i.kind) { default: return viaSwitch(i) } }\n',
      'src/server/kernel/index.ts': "export { settleRoot } from './oracles/root.ts'\n",
    })
    assert.equal(found.length, 1, found.join('\n'))
    assert.ok(found[0]!.startsWith(`${ORACLES}/hop.ts: viaSwitch credits a write`), found[0])
  })
  it('the delete rule flags a resource_deletion judge without protocolStateDeleteHeld', () => {
    const { clean: ok, violating: bad } = deleteInvariant.fixtures
    const file = `${ORACLES}/step-up.ts`
    assert.deepEqual(flagged(ok, deleteInvariant), [])
    const found = flagged({ ...ok, [file]: bad[file]! }, deleteInvariant)
    assert.equal(found.length, 1, found.join('\n'))
    assert.ok(found[0]!.startsWith(`${file}: evaluateFactorBypass credits a delete`), found[0])
  })
  it('the delete rule passes on the checkout and finds every real delete judge without its predicate call', () => {
    assert.deepEqual(deleteInvariant.check(checkout), [])
    const found = edited(
      (rel, text) =>
        rel.endsWith('/delete-held.ts')
          ? text
          : text.replace(
              /\b(?:deleteHeld|transcriptDeleteHeld|protocolStateDeleteHeld)\(/g,
              'Boolean(',
            ),
      deleteInvariant,
    )
    assert.deepEqual(found.flatMap(v => / (\w+) credits a delete /.exec(v)?.[1] ?? []).sort(), [
      'evaluateSameTenantRefusedThenDone',
      'evaluateStepUpFactorBypass',
      'judgeTwinDelete',
    ])
  })
})
