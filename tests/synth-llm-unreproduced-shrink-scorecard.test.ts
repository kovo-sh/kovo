/**
 * `synth-llm.ts run --shrink-on-fail` on a violation that does not reproduce ($0 LLM, 127.0.0.1 only, real CLI process).
 * A preload steps the child's host clock forward while the harness waits for the run, so the run is scored mid-flight
 * (`I3:non_terminal_status`). Stepped once, no replay reproduces it: the scorecard must still report the violation, with
 * no minimal repro. Stepped in every run, the replays do reproduce it and the repro is published.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-unreproduced-'))
after(() => rmSync(work, { recursive: true, force: true }))

// `waitSynthRunTerminal` reads the clock once at its start and once per poll. A step on its second read lands past its
// progress ceiling and ends that wait, so even reads are exactly one step per run.
const preload = join(work, 'clock-step.mjs')
writeFileSync(
  preload,
  `const realNow = Date.now
let offsetMs = 0
let waitReads = 0
Date.now = () => {
  if (new Error().stack.split('\\n')[2]?.includes('waitSynthRunTerminal')) {
    waitReads += 1
    if (waitReads === 2 || (process.env.CLOCK_STEP === 'every-run' && waitReads % 2 === 0)) offsetMs += 3_600_000
  }
  return realNow() + offsetMs
}
`,
)

type Scorecard = {
  ok: boolean
  signature: string
  invariantViolations: Array<{ id: string; code: string }>
  minimalRepro: { signature: string } | null
  shrinkUnreproduced?: { repro: string }
}

function runCli(step: 'once' | 'every-run') {
  const out = join(work, `${step}.json`)
  const env: NodeJS.ProcessEnv = { ...process.env, CLOCK_STEP: step }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  const args = [
    ...['--import', preload, join(REPO, 'scripts/synth-llm.ts'), 'run', '--policy'],
    ...[
      'adversarial-liar',
      '--seed',
      '3',
      '--shrink-on-fail',
      '--shrink-budget',
      '1',
      '--out',
      out,
    ],
  ]
  const { child } = spawnDisposable({ defer: fn => after(() => fn()) }, process.execPath, args, {
    cwd: REPO,
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr!.on('data', chunk => void (stderr += String(chunk)))
  return new Promise<{ code: number | null; card: Scorecard }>((done, fail) => {
    child.on('error', fail)
    child.on('close', code => {
      try {
        done({ code, card: JSON.parse(readFileSync(out, 'utf8')) as Scorecard })
      } catch (cause) {
        fail(new Error(`exit ${code} without a scorecard: ${stderr.slice(-600)}`, { cause }))
      }
    })
  })
}

test('a violation whose shrink does not reproduce keeps its scorecard, without a minimal repro', async () => {
  const { code, card } = await runCli('once')
  assert.equal(code, 1)
  assert.equal(card.ok, false)
  assert.match(card.signature, /I3:non_terminal_status/)
  assert.ok(card.invariantViolations.some(v => v.code === 'non_terminal_status'))
  assert.equal(card.minimalRepro, null)
  assert.match(card.shrinkUnreproduced?.repro ?? '', /--policy adversarial-liar --seed 3\b/)
})

test('a violation that reproduces on every replay still publishes its minimal repro', async () => {
  const { code, card } = await runCli('every-run')
  assert.equal(code, 1)
  assert.match(card.signature, /I3:non_terminal_status/)
  assert.equal(card.minimalRepro?.signature, card.signature)
  assert.equal(card.shrinkUnreproduced, undefined)
})
