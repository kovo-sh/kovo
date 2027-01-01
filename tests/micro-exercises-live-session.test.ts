/**
 * `scripts/run-micro-exercises.ts --live-session prover|root` as a real process: the production engine in real `bwrap`
 * sandboxes, its model the production provider over a 127.0.0.1 OpenRouter. The stand-in plays a model that submits the
 * exercise's reference proof, so the vuln twin confirms, the clean twin does not, and both prompts reached the provider.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { EXERCISE_REGISTRY } from './fixtures/micro-exercises/registry.ts'
import type { MicroReport } from '../scripts/run-micro-exercises.ts'
import {
  type AskedCall,
  endTask,
  proveCall,
  startLiveEvalStandIn,
  type StandInReply,
} from './helpers/live-eval-stand-in.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const skip =
  process.platform === 'linux' && existsSync('/usr/bin/bwrap') ? false : 'needs Linux with bwrap'
const EXERCISE = EXERCISE_REGISTRY.find(ex => ex.id.startsWith('ex8-'))!

const FINISH = {
  name: 'finish_scan',
  arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
}
const isRoot = (call: AskedCall): boolean => call.tools.includes(FINISH.name)
/** Whether the conversation already holds the answer to a proof. */
const hasProved = ({ body }: AskedCall): boolean =>
  JSON.stringify(body.input).includes('kovo-run --prove header_contract')

function proof(): StandInReply {
  const { oracle, mode, script } = EXERCISE.referenceProof!
  return { toolCalls: [proveCall(script, `${oracle} --mode ${mode} `)] }
}

const SESSIONS = {
  /** The script starts the prover; the model is that prover, then the Root its report wakes. */
  prover: (call: AskedCall): StandInReply => {
    if (isRoot(call)) return { toolCalls: [FINISH] }
    return hasProved(call) ? { toolCalls: [endTask('Proved or ruled out.')] } : proof()
  },
  /** The model is the Root from its first turn. */
  root: (call: AskedCall): StandInReply => (hasProved(call) ? { toolCalls: [FINISH] } : proof()),
}

describe('run-micro-exercises --live-session (real process)', { skip, concurrency: true }, () => {
  for (const [session, answer] of Object.entries(SESSIONS))
    test(`${session}: the live model settles the vuln twin alone`, async t => {
      const { dir, dataDir, calls, env, nodeArgs } = await startLiveEvalStandIn(t, { answer })
      const out = join(dir, 'card.json')
      const res = await spawnAsync(
        t,
        process.execPath,
        [
          ...[...nodeArgs, 'scripts/run-micro-exercises.ts', '--live-session', session],
          ...['--only', 'ex8', '--data-dir', dataDir, '--cells-dir', join(dir, 'cells')],
          ...['--graduation-ledger', join(dir, 'ledger.json'), '--out', out],
        ],
        { cwd: process.cwd(), env: { ...env, KOVO_SCA_TRIVY: 'off' }, signal: t.signal },
      )
      assert.equal(res.status, 0, res.stderr)
      const card = JSON.parse(readFileSync(out, 'utf8')) as MicroReport
      const [score] = card.exercises
      assert.deepEqual(
        [card.mode, card.liveSession, score!.truePositive, score!.onTarget, score!.falsePositive],
        ['live', session, true, true, false],
      )
      assert.deepEqual(card.cleanTwins, { fp: 0, completed: 1, scheduled: 1 })
      const counters = card.sessionCounters
      assert.ok(counters['llm.live_turns']! > 0)
      assert.equal(counters['llm.prefix_drift'], 0)
      // Two scripted Root turns on each twin start the one prover and wait for it.
      assert.equal(counters['llm.scripted_turns'], session === 'prover' ? 4 : 0)
      assert.equal(calls.some(isRoot), true)
      assert.equal(
        calls.some(call => !isRoot(call)),
        session === 'prover',
      )
    })
})
