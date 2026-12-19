/**
 * Synth-LLM run watchdog: `timeoutMs` is an idle (no-new-events) budget, not a wall-clock cap. A CPU-starved run that
 * keeps appending events must reach its terminal status instead of being scored mid-flight as `running`
 * (`I3:non_terminal_status` on oversubscribed CI hosts); a hung run still stops after `timeoutMs`, and a run that
 * progresses forever stops at the finite ceiling.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { waitSynthRunTerminal } from '../../scripts/lib/synth-llm/execution-harness.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'

/** Fake run store: `events(t)` is the event count and `status(t)` the run status `t` ms after creation. */
function fakeStore(events: (t: number) => number, status: (t: number) => string) {
  const t0 = Date.now()
  const at = () => Date.now() - t0
  return {
    client: { prepare: () => ({ get: () => ({ n: events(at()) }) }) },
    run: () => ({ status: status(at()) }),
  } as never
}

test('starved but progressing run reaches its terminal status past the idle budget', async () => {
  const store = fakeStore(
    t => Math.floor(t / 20),
    t => (t >= 300 ? 'complete' : 'running'),
  )
  const run = await waitSynthRunTerminal(store, 'r', 100)
  assert.equal(run.status, 'complete')
})

test('hung run with no new events stops after the idle budget', async () => {
  const started = Date.now()
  const run = await waitSynthRunTerminal(
    fakeStore(
      () => 5,
      () => 'running',
    ),
    'r',
    100,
  )
  assert.equal(run.status, 'running')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'hung-run-with-no-new-events',
    ms: Date.now() - started,
    budgetMs: 400,
  })
})

test('endlessly progressing run is bounded by the finite progress ceiling', async () => {
  const started = Date.now()
  const run = await waitSynthRunTerminal(
    fakeStore(
      t => t,
      () => 'running',
    ),
    'r',
    50,
  )
  const elapsed = Date.now() - started
  assert.equal(run.status, 'running')
  assert.ok(elapsed >= 250, `ceiling elapsed ${elapsed}ms`)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'endlessly-progressing-run-is-bounded-by',
    ms: elapsed,
    budgetMs: 1_500,
  })
})

test('a starved wake-up past the idle deadline re-probes progress before declaring the run idle', async () => {
  let blocked = false
  const store = fakeStore(
    t => t,
    t => {
      // Oversubscribed host: the event loop stalls once past the 50ms idle deadline, before the first progress probe.
      if (!blocked) {
        blocked = true
        const end = Date.now() + 80
        while (Date.now() < end) {}
      }
      return t >= 200 ? 'complete' : 'running'
    },
  )
  const run = await waitSynthRunTerminal(store, 'r', 50)
  assert.equal(run.status, 'complete')
})
