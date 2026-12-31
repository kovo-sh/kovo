/**
 * `scripts/flash-dx-eval.mts` provider pinning, offline ($0): the real spec parser, transport and CLI over real HTTP to a
 * 127.0.0.1 `/chat/completions` provider.
 *
 *   - `provider` and `reasoningEffort` are on the wire, and the report counts replies per serving provider;
 *   - with `provider.only` / `provider.ignore`, a reply from another or an unnamed provider is never graded, keeps its
 *     cost, and leaves the eval incomplete (exit 2);
 *   - a spec with an unknown routing key, or with both reasoning controls, is refused before any call.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { EvalReport } from '../scripts/lib/flash-dx-eval-scorecard.mts'
import { parseSpec, SpecError } from '../scripts/lib/flash-dx-eval-spec.mts'
import {
  chatCompletionsTransport,
  providerFailureOf,
} from '../scripts/lib/flash-dx-eval-transport.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/flash-dx-eval.mts')
const API_KEY = 'sk-loopback-provider-pin'
const PIN = { only: ['stepfun/fp8'], ignore: ['azure'], allow_fallbacks: false }

const specOf = (extra: object) => ({
  arms: [{ id: 'a', label: 'a', promptCard: 'Reply with JSON.' }],
  scenarios: [{ id: 's', prompt: 'go' }],
  checks: [{ kind: 'line-count', max: 1 }],
  replyFormat: 'json_object',
  ...extra,
})

/** A loopback provider whose replies carry `served` (e.g. `{ provider: 'StepFun' }`) at the top level. */
async function loopback(t: TestContext, served: object) {
  const seen: Record<string, unknown>[] = []
  const server = createServer(async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    seen.push(JSON.parse(raw) as Record<string, unknown>)
    res.setHeader('content-type', 'application/json')
    res.end(
      JSON.stringify({
        ...served,
        choices: [{ message: { content: '{"ok": true}' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.001 },
      }),
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise(resolve => {
        server.closeAllConnections()
        server.close(resolve)
      }),
  )
  return { seen, baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1` }
}

/** The spawned CLI on `specOf(extra)`, one trial. */
async function runCli(t: TestContext, extra: object, served: object) {
  const { seen, baseUrl } = await loopback(t, served)
  const dir = mkdtempSync(join(tmpdir(), 'flash-dx-provider-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'data/credentials'), { recursive: true, mode: 0o700 })
  writeFileSync(join(dir, 'data/credentials/loopback'), `${API_KEY}\n`, { mode: 0o600 })
  writeFileSync(join(dir, 'spec.json'), JSON.stringify(specOf(extra)))
  const out = join(dir, 'report.json')
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      ...[CLI, '--spec', join(dir, 'spec.json'), '--trials', '1', '--base-url', baseUrl],
      ...['--dump-dir', join(dir, 'dump'), '--out', out],
    ],
    { cwd: ROOT, env: { ...process.env, KOVO_DATA_DIR: join(dir, 'data') }, signal: t.signal },
  )
  return { res, seen, report: () => JSON.parse(readFileSync(out, 'utf8')) as EvalReport }
}

describe('flash-dx-eval provider pinning (real CLI process over a loopback provider)', () => {
  test('pinned routing and effort are on the wire; the allowed provider is graded and counted', async t => {
    const extra = { provider: PIN, reasoningEffort: 'high' }
    const { res, seen, report } = await runCli(t, extra, { provider: 'StepFun' })
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(
      seen.map(({ provider, reasoning }) => ({ provider, reasoning })),
      [{ provider: PIN, reasoning: { effort: 'high' } }],
    )
    const { records, servingProviders, providerRefusals } = report()
    assert.deepEqual(
      records.map(r => [r.pass, r.servingProvider]),
      [[true, 'StepFun']],
    )
    assert.deepEqual(servingProviders, [{ provider: 'StepFun', calls: 1 }])
    assert.equal(providerRefusals, 0)
    assert.match(res.stdout, /^Serving providers: StepFun 1$/m)
  })

  const refused = [
    ['an ignored provider', { ignore: ['azure'] }, { provider: 'Azure' }, 'Azure'],
    ['a provider outside only', { only: ['stepfun/fp8'] }, { provider: 'Azure' }, 'Azure'],
    ['an unnamed provider under a pin', PIN, {}, null],
  ] as const
  for (const [what, provider, served, name] of refused)
    test(`${what} fails the trial ungraded, keeps its cost, and exits 2`, async t => {
      const { res, report } = await runCli(t, { provider }, served)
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

  test('without a pin neither field is sent and an unnamed provider is graded', async t => {
    const { res, seen } = await runCli(t, {}, {})
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(
      seen.map(body => ['provider' in body, 'reasoning' in body]),
      [[false, false]],
    )
    assert.match(res.stdout, /^Serving providers: \(not named\) 1$/m)
  })
})

describe('flash-dx-eval provider spec, transport and attestation', () => {
  test('parseSpec output drives the real transport, which decodes the serving provider', async t => {
    const { seen, baseUrl } = await loopback(t, { provider: 'StepFun' })
    const spec = parseSpec(specOf({ provider: PIN, reasoningEffort: 'low' }), null)
    const res = await chatCompletionsTransport(
      baseUrl,
      API_KEY,
      5_000,
    )({
      model: 'm',
      system: '',
      user: 'go',
      maxOutputTokens: 100,
      reasoning: { effort: spec.reasoningEffort! },
      provider: spec.provider,
    })
    assert.equal(res.ok && res.servingProvider, 'StepFun')
    assert.deepEqual([seen[0]!.provider, seen[0]!.reasoning], [PIN, { effort: 'low' }])
  })

  test('to OpenRouter every request asks for hosts that store no prompts', async t => {
    const sent: unknown[] = []
    t.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
      sent.push(JSON.parse(String(init.body)).provider)
      return new Response('{}', { status: 500 })
    })
    const send = chatCompletionsTransport('https://openrouter.ai/api/v1', API_KEY, 5_000)
    const request = { model: 'm', system: '', user: 'go', maxOutputTokens: 100, reasoning: null }
    for (const provider of [null, PIN]) await send({ ...request, provider })
    const refused = { zdr: true, data_collection: 'deny' }
    assert.deepEqual(sent, [refused, { ...PIN, ...refused }])
  })

  test('a spec is refused for both reasoning controls, an unknown effort or a malformed provider', () => {
    const cases: readonly (readonly [object, RegExp])[] = [
      [{ reasoningEffort: 'high', maxReasoningTokens: 600 }, /set only one of them/],
      [{ reasoningEffort: 'max' }, /reasoningEffort: "max" is not one of low \| medium \| high/],
      [{ provider: { only: ['stepfun'], onyl: ['x'] } }, /provider: Unrecognized key: "onyl"/],
      [{ provider: { only: [] } }, /provider\.only: /],
      [{ provider: null }, /provider: /],
    ]
    for (const [extra, message] of cases)
      assert.throws(
        () => parseSpec(specOf(extra), null),
        (err: unknown) => err instanceof SpecError && message.test(err.message),
        JSON.stringify(extra),
      )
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
