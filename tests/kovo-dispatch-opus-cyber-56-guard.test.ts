/**
 * OPUS56-REDTEAM-SEAT: `--model opus-cyber-56` (claude-opus-5-6) is a research-only red-team seat. Every job asking
 * for it (a lone 1-job dispatch and a DAG node alike) is refused pre-spawn unless it runs `--mode research` with an
 * explicit proactive-cyber opt-in and no kernel / R3-05 lane, while plain `opus`, the exit-42 Tier-1.5 hop and its
 * custody default stay pinned to claude-opus-5-5. Only a session pinned to claude-opus-5-6 (the code reviewer's hop)
 * resolves to its custody tier (`cyberTierPinning`).
 *
 * Real chain: the shipped parseDispatchArgs / dispatch-cyber-env custody parser in process, plus the real
 * scripts/kovo-dispatch.mjs spawned end to end (`--dry-run` admits nothing past the plan).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  CYBER_MODELS,
  OPUS_CYBER_56_MODEL,
  OPUS_CYBER_MODEL,
  cyberHopTier,
  cyberTierFor,
  cyberTierPinning,
  loadCyberEnv,
} from '../scripts/lib/dispatch-cyber-env.mts'
import { OPUS_CYBER_56_SEAT_REFUSED } from '../scripts/lib/dispatch-proactive-cyber.mts'
import { nextEscalationModel } from '../scripts/lib/kovo-dispatch-escalation.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const { parseDispatchArgs, MODEL_MAP } = (await import(pathToFileURL(DISPATCH).href)) as {
  parseDispatchArgs(argv: string[], o: { env: Record<string, string>; cwd: string }): unknown
  MODEL_MAP: Record<string, { expectedModel: string; workerModel?: string }>
}

const dir = mkdtempSync(join(tmpdir(), 'kovo-opus56-seat-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const PROMPT = join(dir, 'brief.md')
writeFileSync(PROMPT, '# Audit\n\nRead the dispatcher and report findings.\n')
const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_POOL_OFF: '1' }

const single = (...extra: string[]) => [
  '--stream',
  'opus56-seat',
  '--prompt-file',
  PROMPT,
  '--model',
  OPUS_CYBER_56_MODEL,
  ...extra,
]
const parse = (argv: string[]) => parseDispatchArgs(argv, { env, cwd: dir })
const refused = (argv: string[], why: RegExp) =>
  assert.throws(
    () => parse(argv),
    (err: Error) => err.message.startsWith(OPUS_CYBER_56_SEAT_REFUSED) && why.test(err.message),
  )

describe('opus-cyber-56 research-only seat', () => {
  test('plain opus and its exit-42 hop stay on claude-opus-5-5', () => {
    assert.equal(cyberTierFor('opus'), OPUS_CYBER_MODEL)
    assert.equal(
      cyberHopTier('opus', 'genuine-safety-stop', () => true),
      OPUS_CYBER_MODEL,
    )
    assert.ok(CYBER_MODELS.includes(OPUS_CYBER_56_MODEL))
    for (const m of ['opus', 'fable', OPUS_CYBER_MODEL, OPUS_CYBER_56_MODEL, 'claude-opus-5-6'])
      assert.notEqual(cyberTierFor(m), OPUS_CYBER_56_MODEL)
    // Only the pinned expected model picks the seat's custody tier (the 5-6 code reviewer's hop); 5-5 callers never do.
    assert.equal(cyberTierPinning(OPUS_CYBER_MODEL, 'claude-opus-5-5'), OPUS_CYBER_MODEL)
    assert.equal(cyberTierPinning(OPUS_CYBER_MODEL, 'claude-opus-5-6'), OPUS_CYBER_56_MODEL)
    assert.equal(cyberTierPinning(OPUS_CYBER_MODEL, 'claude-sonnet-5-5'), OPUS_CYBER_MODEL)
    const ready = () => true
    assert.equal(
      nextEscalationModel(OPUS_CYBER_56_MODEL, 'genuine-safety-stop', {
        mode: 'research',
        cyberReady: ready,
      }),
      null,
    )
    assert.equal(MODEL_MAP.opus.expectedModel, 'claude-opus-5-5')
    assert.equal(MODEL_MAP[OPUS_CYBER_MODEL].expectedModel, 'claude-opus-5-5')
    assert.equal(MODEL_MAP[OPUS_CYBER_56_MODEL].expectedModel, 'claude-opus-5-6')
    assert.equal(MODEL_MAP[OPUS_CYBER_56_MODEL].workerModel, OPUS_CYBER_56_MODEL)

    const custody = join(dir, 'anthropic-cyber.env') // no model keys: each tier falls back to its own default
    writeFileSync(custody, 'ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=k\n')
    const custodyEnv = { KOVO_CYBER_ENV_FILE: custody }
    const opusCyber = loadCyberEnv(OPUS_CYBER_MODEL, custodyEnv)
    assert.ok(opusCyber.ok)
    assert.equal(opusCyber.model, 'claude-opus-5-5')
    const seat = loadCyberEnv(OPUS_CYBER_56_MODEL, custodyEnv)
    assert.ok(seat.ok)
    assert.equal(seat.model, 'claude-opus-5-6')
  })

  test('refuses every non-research mode, kernel lane, and a missing opt-in (1-job included)', () => {
    for (const mode of ['implement', 'review', 'ops'])
      refused(single('--mode', mode, '--allow-proactive-cyber'), new RegExp(`mode=${mode}`))
    refused(single('--allow-proactive-cyber'), /mode=implement/) // the default mode
    refused(
      single('--mode', 'research', '--allow-proactive-cyber', '--allow-kernel'),
      /allowKernel/,
    )
    refused(
      single('--mode', 'research', '--allow-proactive-cyber', '--kernel-review'),
      /kernelReview/,
    )
    refused(single('--mode', 'research'), /missing --allow-proactive-cyber/)
  })

  test('a DAG node needs the same seat (per-job opt-in admits it)', () => {
    const dag = (job: Record<string, unknown>) => {
      const path = join(dir, `dag-${Object.keys(job).join('-') || 'bare'}.json`)
      const base = {
        id: 'a',
        stream: 'opus56-dag',
        promptFile: PROMPT,
        model: OPUS_CYBER_56_MODEL,
        mode: 'research',
      }
      writeFileSync(path, JSON.stringify([{ ...base, ...job }]))
      return ['--dag', path]
    }
    refused(dag({}), /missing --allow-proactive-cyber/)
    refused(dag({ allowProactiveCyber: true, allowKernel: true }), /allowKernel/)
    assert.doesNotThrow(() => parse(dag({ allowProactiveCyber: true })))
  })

  test('the real dispatcher admits only the research seat and pins claude-opus-5-6', async t => {
    const run = (args: string[]) =>
      spawnAsync(t, process.execPath, [DISPATCH, ...args], { cwd: REPO, env, signal: t.signal })
    const [ok, bare] = await Promise.all([
      run(single('--mode', 'research', '--allow-proactive-cyber', '--dry-run')),
      run(single('--mode', 'research', '--dry-run')),
    ])
    assert.equal(ok.status, 0, ok.stderr)
    const plan = JSON.parse(ok.stdout) as {
      jobs: { model: string; mode: string; expectedModel: string }[]
    }
    assert.deepEqual(
      plan.jobs.map(j => [j.model, j.mode, j.expectedModel]),
      [[OPUS_CYBER_56_MODEL, 'research', 'claude-opus-5-6']],
    )
    assert.equal(bare.status, 2, bare.stderr)
    assert.match(
      bare.stderr,
      new RegExp(`${OPUS_CYBER_56_SEAT_REFUSED}: .*missing --allow-proactive-cyber`),
    )
  })
})
