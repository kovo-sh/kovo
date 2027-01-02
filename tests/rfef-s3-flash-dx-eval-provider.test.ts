/**
 * `scripts/flash-dx-eval.mts` provider pinning, offline ($0): the real spec parser and CLI over the live eval gateway and the
 * production provider, whose OpenRouter is a 127.0.0.1 server.
 *
 *   - `provider` is on the wire, and the report counts replies per serving provider;
 *   - with `provider.only` / `provider.ignore`, a reply from another or an unnamed provider is never graded, keeps its
 *     cost, and leaves the eval incomplete (exit 2);
 *   - nothing but the locked production model is ever called: no flag names another, and a merge gate is refused;
 *   - a spec with an unknown routing key, or with limits of its own, is refused before any call.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { EvalReport } from '../scripts/lib/flash-dx-eval-scorecard.mts'
import { parseSpec, SpecError } from '../scripts/lib/flash-dx-eval-spec.mts'
import { providerFailureOf } from '../scripts/lib/flash-dx-eval-transport.mts'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import { type StandInOptions, startLiveEvalStandIn } from './helpers/live-eval-stand-in.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/flash-dx-eval.mts')
const PIN = { only: ['stepfun/fp8'], ignore: ['azure'], allow_fallbacks: false }

const specOf = (extra: object) => ({
  arms: [{ id: 'a', label: 'a', promptCard: 'Reply with JSON.' }],
  scenarios: [{ id: 's', prompt: 'go' }],
  checks: [{ kind: 'line-count', max: 1 }],
  replyFormat: 'json_object',
  ...extra,
})

/** The spawned CLI on `specOf(extra)`, one trial, its replies served by `host`. */
async function runCli(
  t: TestContext,
  extra: object,
  host: StandInOptions['host'],
  over: { readonly args?: readonly string[]; readonly env?: NodeJS.ProcessEnv } = {},
) {
  const answer = () => ({ text: '{"ok": true}' })
  const standIn = await startLiveEvalStandIn(t, { answer, costUsd: 0.001, host })
  const { dir, calls, env, nodeArgs } = standIn
  const spec = join(dir, 'spec.json')
  writeFileSync(spec, JSON.stringify(specOf(extra)))
  const out = join(dir, 'report.json')
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      ...[...nodeArgs, CLI, '--spec', spec, '--trials', '1'],
      ...['--dump-dir', join(dir, 'dump'), '--out', out, ...(over.args ?? [])],
    ],
    { cwd: ROOT, env: { ...env, ...over.env }, signal: t.signal },
  )
  return { res, calls, report: () => JSON.parse(readFileSync(out, 'utf8')) as EvalReport }
}

describe('flash-dx-eval provider pinning (real CLI process over a loopback provider)', () => {
  test('the pinned routing is on the wire, to the locked model; the allowed provider is graded and counted', async t => {
    const { res, calls, report } = await runCli(t, { provider: PIN }, 'StepFun')
    assert.equal(res.status, 0, res.stderr)
    assert.equal(calls.length, 1)
    const [{ body }] = calls as [(typeof calls)[number]]
    assert.equal(body.model, DEFAULT_PROVIDER.model)
    assert.partialDeepStrictEqual(body.provider, { ...PIN, data_collection: 'deny', zdr: true })
    const { model, records, servingProviders, providerRefusals } = report()
    assert.equal(model, DEFAULT_PROVIDER.model)
    assert.deepEqual(
      records.map(r => [r.pass, r.servingProvider]),
      [[true, 'StepFun']],
    )
    assert.deepEqual(servingProviders, [{ provider: 'StepFun', calls: 1 }])
    assert.equal(providerRefusals, 0)
    assert.match(res.stdout, /^Serving providers: StepFun 1$/m)
    assert.match(res.stdout, /^LIVE_EVAL_PROVIDER calls=1 .* spent=\$0\.0010 budget=\$1\.0000 /m)
  })

  const refused = [
    ['an ignored provider', { ignore: ['azure'] }, 'Azure'],
    ['a provider outside only', { only: ['stepfun/fp8'] }, 'Azure'],
    ['an unnamed provider under a pin', PIN, null],
  ] as const
  for (const [what, provider, name] of refused)
    test(`${what} fails the trial ungraded, keeps its cost, and exits 2`, async t => {
      const { res, report } = await runCli(t, { provider }, name)
      assert.equal(res.status, 2, res.stderr)
      const { records, servingProviders, providerRefusals, totalCostUsd } = report()
      assert.deepEqual(
        records.map(r => [r.pass, r.codeLines, r.failures.map(f => f.failureClass)]),
        [[false, null, ['provider_not_attested']]],
      )
      assert.deepEqual(servingProviders, [{ provider: name, calls: 1 }])
      assert.equal(providerRefusals, 1)
      assert.equal(totalCostUsd, 0.001)
      assert.match(res.stdout, /Replies from no attested provider: 1 \(eval incomplete, exit 2\)/)
    })

  test('without a pin an unnamed provider is graded; every call still asks for hosts that store no prompts', async t => {
    const { res, calls } = await runCli(t, {}, null)
    assert.equal(res.status, 0, res.stderr)
    const provider = calls[0]!.body.provider as Record<string, unknown>
    assert.partialDeepStrictEqual(provider, { data_collection: 'deny', zdr: true })
    assert.equal(provider.ignore, undefined)
    assert.match(res.stdout, /^Serving providers: \(not named\) 1$/m)
  })

  test('no flag names another model, endpoint or key, and a merge gate is refused: nothing is sent', async t => {
    const flags = ['--model', '--base-url', '--credential-id', '--max-output-tokens']
    const runs = [
      ...flags.map(flag => ({ args: [flag, 'x'], why: new RegExp(`Unknown option '${flag}'`) })),
      { env: { KOVO_MERGE_GATE: '1' }, why: /live_provider_refused/ },
    ]
    await Promise.all(
      runs.map(async ({ why, ...over }) => {
        const { res, calls } = await runCli(t, {}, 'StepFun', over)
        assert.equal(res.status, 1)
        assert.match(res.stderr, why)
        assert.equal(calls.length, 0)
      }),
    )
  })
})

describe('flash-dx-eval provider spec and attestation', () => {
  test('a spec is refused for limits of its own, a malformed provider, or tools without tool_calls', () => {
    const arm = { id: 'a', label: 'a', promptCard: '' }
    const tools = [{ name: 'bash', description: 'Run a command.', parameters: { type: 'object' } }]
    const cases: readonly (readonly [object, RegExp])[] = [
      [{ reasoningEffort: 'high' }, /reasoningEffort: retired, the operator's profile/],
      [{ maxReasoningTokens: 600 }, /maxReasoningTokens: retired/],
      [{ maxOutputTokens: 900 }, /maxOutputTokens: retired/],
      [{ provider: { only: ['stepfun'], onyl: ['x'] } }, /provider: Unrecognized key: "onyl"/],
      [{ provider: { only: [] } }, /provider\.only: /],
      [{ provider: null }, /provider: /],
      [{ arms: [{ ...arm, tools }] }, /"tools" and replyFormat "tool_calls" go together/],
      [{ replyFormat: 'tool_calls' }, /"tools" and replyFormat "tool_calls" go together/],
      [{ arms: [{ ...arm, tools: [{ name: 'bash' }] }] }, /tools: expected a non-empty array/],
    ]
    for (const [extra, message] of cases)
      assert.throws(
        () => parseSpec(specOf(extra), null),
        (err: unknown) => err instanceof SpecError && message.test(err.message),
        JSON.stringify(extra),
      )
    const offered = { arms: [{ ...arm, tools }], replyFormat: 'tool_calls' }
    assert.deepEqual(parseSpec(specOf(offered), null).arms[0]!.tools, tools)
  })

  test('display names match slugs; an ambiguous name is refused', () => {
    const allows = (routing: Parameters<typeof providerFailureOf>[0], served: string | null) =>
      providerFailureOf(routing, served) === null
    const cases = [
      [{ only: ['atlas-cloud/fp8'] }, 'AtlasCloud', true],
      [{ only: ['novita'] }, 'NovitaAI', true],
      [{ only: ['stepfun', 'novita'] }, 'Novita', true],
      [{ only: ['stepfun/fp8'] }, 'stepfun/fp8', true],
      [{ only: ['stepfun/fp8'] }, 'stepfun/int4', false],
      [{ only: ['google-vertex'] }, 'Google', false],
      [{ ignore: ['azure'] }, 'StepFun', true],
      [{ ignore: ['azure/eastus'] }, 'Azure', false],
      [{ ignore: ['google-vertex'] }, 'Google', false],
      [{ only: ['azure'], ignore: ['azure'] }, 'Azure', false],
      [{ ignore: ['azure'] }, '-', false],
      [{ sort: 'price' }, null, true],
      [null, 'Azure', true],
    ] as const
    for (const [routing, served, ok] of cases)
      assert.equal(
        allows(routing as Parameters<typeof providerFailureOf>[0], served),
        ok,
        `${JSON.stringify(routing)} served by ${served}`,
      )
  })
})
