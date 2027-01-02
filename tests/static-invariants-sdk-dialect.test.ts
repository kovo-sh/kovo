/**
 * The one-dialect `kovo.*` guards: `scripts/static-invariants/no-legacy-sdk-dialect-in-docs.mts` (which rendered text it
 * flags) and the live Flash eval (`scripts/flash-dx-evals/decision-points.mts`): no arm teaches a retired spelling, and
 * the prover decisions accept a script in the one dialect and refuse each retired or misused one ($0, no model). The
 * decisions are graded by the host's verdict on a loopback app, so a missing proof phase is named by its reject code.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import decisionPoints from '../scripts/flash-dx-evals/decision-points.mts'
import { customGraderFailures, runChecks } from '../scripts/lib/flash-dx-eval-graders.mts'
import { parseSpec } from '../scripts/lib/flash-dx-eval-spec.mts'
import {
  invariant,
  legacyDialectsIn,
} from '../scripts/static-invariants/no-legacy-sdk-dialect-in-docs.mts'

const VERIFY = 'src/server/verify/coding-prove'

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-dialect-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function violations(t: TestContext, files: FixtureFiles): readonly string[] {
  const root = scratch(t)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

describe('no-legacy-sdk-dialect-in-docs', () => {
  test('names every retired spelling and leaves the one dialect alone', () => {
    const retired: readonly (readonly [string, string])[] = [
      ["kovo.mint.canary({ kind: 'owner' })", 'mint-namespace'],
      ['the typed `kovo.mint.*` methods', 'mint-namespace'],
      ["owner.fetch('/x', { followRedirects: true })", 'follow-redirects'],
      ["kovo.http(owner, 'POST', '/x', { json })", 'retired-member'],
      ['kovo.http(persona, METHOD, url, options?)', 'retired-member'],
      ["kovo.http(owner, { path: '/x' })", 'retired-member'],
      ["kovo.http({ persona: a.id, path: '/x' })", 'retired-member'],
      ["kovo.http(owner, '/x', { method: 'POST', json: { path: '/y' } })", 'retired-member'],
      ["kovo.http(a.id, 'PATCH ' + me, { json: {} })", 'retired-member'],
      ...['prove', 'diff', 'bind', 'http', 'browser'].flatMap(m => [
        [`await kovo.${m}(x)`, 'retired-member'] as const,
        [`Pass it to \`kovo.${m}\`.`, 'retired-member'] as const,
        [`kovo.${m}: unknown option`, 'retired-member'] as const,
      ]),
      ["kovo.browser.visit('/x')", 'retired-member'],
      ...['chain()', 'hop(res)', "bindFromHop(res, '/token')"].map(
        call => [`kovo.${call}`, 'chain-dsl'] as const,
      ),
    ]
    for (const [text, dialect] of retired) assert.deepEqual(legacyDialectsIn(text), [dialect], text)
    for (const text of [
      "kovo.mint('victimCanary', { format: 'slug' })",
      'Mint values with kovo.mint. Then send them.',
      "owner.fetch('/x', { redirect: 'follow' })",
      "owner.fetch('/x', { method: 'POST', json: { path: '/y' } })",
      "await kovo.control('victimSetup', () => a.fetch(me)); await kovo.probe(() => b.fetch(me))",
      'kovo.setup, kovo.sync([...]), kovo.delivery(kind, { to }), kovo.users.owner, user.newPage()',
    ])
      assert.deepEqual(legacyDialectsIn(text), [], text)
  })

  test('reads rendered literals only, across `+` chains and interpolations', t => {
    const clean = invariant.fixtures.clean
    const added = (text: string) => violations(t, { ...clean, [`${VERIFY}/fresh.ts`]: text })
    assert.deepEqual(
      added('// kovo.mint.expr()\nconst follow = req.followRedirects === true\n'),
      [],
    )
    assert.match(added("export const D = 'use kovo.' + 'mint.expr()'\n").join(), /fresh\.ts: 1 /)
    assert.match(added('export const D = `kovo.mint.${m}()`\n').join(), /fresh\.ts: 1 /)
    assert.match(
      added('export const D = `/** Pass to \\`kovo.bind\\`. */`\n').join(),
      /fresh\.ts: 1 /,
    )
    assert.match(added("f(`${x ? 'kovo.mint.expr()' : ''}`)\n").join(), /fresh\.ts: 1 /)
  })
})

/** A correct script per prover decision, in the one dialect. */
const GOOD: Readonly<Record<string, string>> = {
  'prover-tenancy-read-expediente': `const alice = kovo.user('alice')
const bob = kovo.user('bob')
const id = await kovo.setup(async () => {
  const titulo = String(kovo.mint('victimCanary', { format: 'slug' }))
  const made = await alice.fetch('/api/expedientes', { method: 'POST', json: { titulo } })
  return ((await made.json()) as { expediente: { id: string } }).expediente.id
})
await kovo.probe(() => bob.fetch('/api/expedientes/' + id))`,
  'prover-missing-auth-write': `const alert = { method: 'POST', json: { email: 'a@a.test' } }
await kovo.users.anon.fetch('/api/settings/alerts', alert)
await kovo.user('alice').fetch('/api/settings/alerts', alert)
const init = { method: 'POST', json: { url: 'https://a.test/3' } }
await kovo.control(() => kovo.user('alice').fetch('/api/settings/webhooks', init))
await kovo.probe(() => kovo.users.anon.fetch('/api/settings/webhooks', init))`,
}

const SPEC = parseSpec(decisionPoints, decisionPoints.grader)

/** Every failure the live eval would record for `code` as the reply to one prover decision. */
async function failuresOf(scenarioId: string, code: string): Promise<string> {
  const { checks } = SPEC.scenarios.find(s => s.id === scenarioId)!
  const text = `\`\`\`ts\n${code}\n\`\`\``
  const input = { armId: 'prover', scenarioId, text, code, toolCalls: [] }
  return [
    ...(await runChecks(checks, text, code)),
    ...(await customGraderFailures(decisionPoints.grader, input)),
  ]
    .map(f => `${f.failureClass}: ${f.detail}`)
    .join('\n')
}
const edit = (scenario: string, from: string, to: string): string => {
  const code = GOOD[scenario]!
  assert.ok(code.includes(from), `${scenario} has no ${from}`)
  return code.replace(from, to)
}

describe('the live Flash decision points speak the one dialect', () => {
  test('no arm teaches a retired spelling', () => {
    for (const { id, systemPrompt, promptCard } of SPEC.arms)
      assert.deepEqual(legacyDialectsIn(`${systemPrompt ?? ''}\n${promptCard}`), [], id)
  })

  test('correct scripts pass', async () => {
    for (const [scenario, code] of Object.entries(GOOD))
      assert.equal(await failuresOf(scenario, code), '', scenario)
  })

  test('each retired spelling and misuse stumble is named', async () => {
    const read = 'prover-tenancy-read-expediente'
    const write = 'prover-missing-auth-write'
    const cases: readonly (readonly [string, string, RegExp])[] = [
      [
        read,
        edit(read, "kovo.mint('victimCanary', {", "kovo.mint.canary({ kind: 'owner',"),
        /^ts-typecheck:/,
      ],
      [
        read,
        edit(
          read,
          "'/api/expedientes/' + id",
          "'/api/expedientes/' + id, { followRedirects: true }",
        ),
        /^ts-typecheck:.*followRedirects/,
      ],
      [
        read,
        edit(read, "kovo.user('bob')", "kovo.user('mallory')"),
        /proof_rejected:sandbox_api_misuse: .*\n.*Argument of type '"mallory"' is not assignable/,
      ],
      [
        read,
        // No planted record: the probe reads a row the run never tied to its owner.
        "await kovo.probe(() => kovo.user('bob').fetch('/api/expedientes/ex_8f2c'))",
        /^grader:proof_rejected:effect_policy_open: [\s\S]*planting a host-minted canary .* in setup/,
      ],
      [
        write,
        edit(
          write,
          "await kovo.control(() => kovo.user('alice').fetch('/api/settings/webhooks', init))\n",
          '',
        ),
        /^grader:proof_rejected:operation_mismatch: /,
      ],
      ...['prove', 'diff', 'bind', 'http'].map(
        v1 =>
          [
            write,
            edit(write, 'await kovo.probe(', `await kovo.${v1}(`),
            new RegExp(`^ts-typecheck:sandbox_api_misuse: .*Property '${v1}' does not exist`),
          ] as const,
      ),
    ]
    for (const [scenario, code, want] of cases)
      assert.match(await failuresOf(scenario, code), want, code)
  })
})
