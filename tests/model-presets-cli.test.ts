/**
 * Every script that takes `--model-preset <name>`, as a real process over a real operator store whose models answer on
 * 127.0.0.1 ($0). The resolver itself: model-presets.test.ts.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import type { LiveReport } from '../scripts/eval-tier2-stratified-live.mts'
import type { EvalReport } from '../scripts/lib/flash-dx-eval-scorecard.mts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { loadScreenCases } from '../scripts/lib/tier2-stratified-census.mts'
import { KEY, LOCKED, OTHER, presetOperator, rowsOf } from './helpers/model-preset-operator.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { statedAs } from './helpers/stated-verdict.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = join(import.meta.dirname, '..')

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_CREDENTIALS_DIR: undefined,
  KOVO_MERGE_GATE: undefined,
  KOVO_OFFLINE: undefined,
  // No script may read it: every live run below happens with it set.
  KOVO_MODEL_PRESET: 'other',
})
const scratch = mkdtempSync(join(tmpdir(), 'kovo-model-presets-'))
after(() => {
  rmSync(scratch, { recursive: true, force: true })
  env[Symbol.dispose]()
})

/** A model on 127.0.0.1 that answers every turn with `reply`; `models`: who was asked for. */
async function loopback(t: TestContext, reply: Parameters<typeof promptAwarePolicy>[0]) {
  const policy = promptAwarePolicy(reply)
  const server = await createSynthLlmServer({ seed: 'model-presets', policy })
  t.after(() => server.close())
  const models = () => policy.requests.map(r => (r.body as { model?: unknown }).model)
  return { endpoint: server.baseUrlFor(DEFAULT_SYNTH_SESSION), models }
}

const script = (t: TestContext, name: string, args: readonly string[], dataDir?: string) =>
  spawnAsync(t, process.execPath, [join(ROOT, 'scripts', name), ...args], {
    cwd: ROOT,
    env: { ...process.env, ...(dataDir === undefined ? {} : { KOVO_DATA_DIR: dataDir }) },
    signal: t.signal,
  })

describe('--model-preset', { concurrency: true }, () => {
  test('the stratified eval runs on the locked model unless the flag names a preset, and says which', async t => {
    const decoy = loadScreenCases(null).find(c => c.stratum === 'g4_open')
    assert.ok(decoy)
    const live = async (...flags: string[]) => {
      const args = { reasoning: 'Restricted.', ...statedAs('open'), citations: [] }
      const model = await loopback(t, () => ({
        ...{ kind: 'tool_calls', calls: [{ name: 'submit_verdict', arguments: args }] },
      }))
      const { dataDir } = await presetOperator(scratch, model.endpoint)
      const out = mkdtempSync(join(scratch, 'out-'))
      const res = await script(t, 'eval-tier2-stratified-live.mts', [
        ...['--live', '--cases', decoy.item.id, '--data-dir', dataDir, '--out-dir', out, ...flags],
      ])
      assert.equal(res.status, 1, `a partial corpus is never a pass\n${res.stderr}`)
      const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as LiveReport
      const summary = readFileSync(join(out, 'summary.md'), 'utf8')
      return { report, summary, models: new Set(model.models()) }
    }
    const [locked, preset] = await Promise.all([live(), live('--model-preset', 'other')])

    assert.deepEqual([locked.report.modelPreset, locked.report.locked1017], [null, true])
    assert.deepEqual(locked.models, new Set([LOCKED]))
    assert.match(locked.summary, /model preset: none, locked1017: true/)
    assert.doesNotMatch(locked.summary, /NOT THE LOCKED MODEL/)

    assert.deepEqual([preset.report.modelPreset, preset.report.locked1017], ['other', false])
    assert.deepEqual(
      preset.report.selectedProfiles.map(p => p.model),
      [OTHER, LOCKED],
    )
    assert.deepEqual(preset.models, new Set([OTHER]))
    assert.match(preset.summary, /^NOT THE LOCKED MODEL.*\nmodel preset: other, locked1017: false/)
  })

  test('the stratified eval refuses the retired flags, an unknown preset and a preset without --live', async t => {
    const { dataDir } = await presetOperator(scratch)
    const run = (...args: string[]) => script(t, 'eval-tier2-stratified-live.mts', args)
    const out = mkdtempSync(join(scratch, 'out-'))
    const at = ['--data-dir', dataDir, '--out-dir', out]
    const refused = await Promise.all([
      run('--live', '--allow-flash-family', ...at),
      run('--dry-run', '--model-preset', 'other'),
      run('--live', '--model-preset', 'nope', ...at),
    ])
    for (const r of refused) assert.deepEqual([r.status, r.stdout], [2, ''])
    const [family, dry, unknown] = refused.map(r => r.stderr)
    assert.match(family!, /Unknown option '--allow-flash-family'/)
    assert.match(dry!, /--model-preset needs --live/)
    assert.match(unknown!, /unknown model preset "nope" \(available: other, locked\)/)
  })

  test('flash-dx-eval calls the first profile of the preset and reports it', async t => {
    const model = await loopback(t, () => ({ kind: 'text', text: '{"ok": true}' }))
    const { dataDir } = await presetOperator(scratch, model.endpoint)
    const dir = mkdtempSync(join(scratch, 'dx-'))
    const spec = (name: string, extra: object): string => {
      const path = join(dir, name)
      const arms = [{ id: 'a', label: 'a', promptCard: 'Reply with JSON.' }]
      const scenarios = [{ id: 's', prompt: 'go' }]
      const checks = [{ kind: 'line-count', max: 1 }]
      const body = { arms, scenarios, checks, replyFormat: 'json_object', ...extra }
      writeFileSync(path, JSON.stringify(body))
      return path
    }
    const out = join(dir, 'report.json')
    const run = (specPath: string, ...args: string[]) => {
      const fixed = ['--trials', '1', '--dump-dir', join(dir, 'dump'), '--out', out]
      return script(t, 'flash-dx-eval.mts', ['--spec', specPath, ...fixed, ...args], dataDir)
    }
    const plain = spec('plain.json', {})

    const routed = spec('routed.json', { provider: { only: ['hosta'] } })
    const [done, routing, ambient, dry] = await Promise.all([
      run(plain, '--model-preset', 'other'),
      run(routed, '--model-preset', 'other'),
      run(plain),
      run(plain, '--model-preset', 'other', '--dry-run'),
    ])
    assert.equal(done.status, 0, done.stderr)
    assert.deepEqual(model.models(), [OTHER], 'the other three sent nothing')
    const report = JSON.parse(readFileSync(out, 'utf8')) as EvalReport
    assert.deepEqual([report.model, report.modelPreset], [OTHER, 'other'])
    assert.match(done.stdout, /^Model preset: other /m)
    assert.match(done.stdout, /model_preset=other model=vendor\/other-flash/)

    assert.equal(routing.status, 1)
    assert.match(routing.stderr, /provider routing needs an OpenRouter profile/)
    assert.equal(ambient.status, 1, 'KOVO_MODEL_PRESET alone picks nothing')
    assert.match(ambient.stderr, /no usable OpenRouter profile of deepseek/)
    assert.match(dry.stdout, /model preset: other/)
  })

  test('the provider canary asks the profiles of a preset, and refuses it beside --profile-filter', async t => {
    const model = await loopback(t, () => ({ kind: 'text', text: 'ok' }))
    const { dataDir } = await presetOperator(scratch, model.endpoint)
    const before = rowsOf(dataDir)
    const canary = (...args: string[]) =>
      script(t, 'preflight-provider-canary.mjs', ['--json', '--data-dir', dataDir, ...args])
    const [both, unknown, pass] = await Promise.all([
      canary('--model-preset', 'other', '--profile-filter', 'Locked'),
      canary('--model-preset', 'nope'),
      canary('--model-preset', 'other'),
    ])
    assert.deepEqual([both.status, both.stdout], [2, ''])
    assert.match(both.stderr, /--model-preset and --profile-filter are mutually exclusive/)
    assert.equal(unknown.status, 1)
    assert.match(unknown.stderr, /available: other, locked/)
    assert.equal(pass.status, 0, pass.stderr)
    const { rows } = JSON.parse(pass.stdout) as { rows: { profile: string; ok: boolean }[] }
    assert.deepEqual(
      rows.map(r => [r.profile, r.ok]),
      [
        ['Other', true],
        ['Locked', true],
      ],
    )
    assert.deepEqual(model.models().toSorted(), [LOCKED, OTHER].toSorted())
    assert.deepEqual(rowsOf(dataDir), before)
  })

  test('configure-model-pool --list-presets names what each preset resolves to, and writes nothing', async t => {
    const { dataDir, keyOf } = await presetOperator(scratch)
    chmodSync(keyOf('Other'), 0o644)
    const before = rowsOf(dataDir)
    const list = (...args: string[]) =>
      script(t, 'configure-model-pool.ts', ['--data-dir', dataDir, '--list-presets', ...args])
    const [listed, mixed] = await Promise.all([list(), list('--list')])
    assert.equal(listed.status, 0, listed.stderr)
    assert.match(listed.stdout, /^other: UNUSABLE \(switched off for everybody else\)$/m)
    assert.match(listed.stdout, /\[unusable\] .*the key of "Other" is unusable/)
    assert.match(listed.stdout, /^locked: ok\n {2}500 {2}Locked {2}deepseek/m)
    assert.doesNotMatch(listed.stdout + listed.stderr, new RegExp(KEY))
    assert.deepEqual(rowsOf(dataDir), before)
    assert.equal(mixed.status, 1)
    assert.match(mixed.stderr, /--list cannot be combined with --list-presets/)
  })
})
