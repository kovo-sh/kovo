/** SYNTHETIC: a long Root loop written through the real recorder and transcript writer. No run ever looked like this. */
import { randomUUID } from 'node:crypto'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import { failedWith } from '../../src/server/observability/loop-call-facts.ts'
import { openLoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import type { Store } from '../../src/server/store.ts'

const USAGE = {
  ...{ inputTokens: 41_250, cachedInputTokens: 40_100, outputTokens: 312, costUsd: 0.0021 },
}
const TOOL_OUTPUT = 'src/handlers/items.ts:42: export async function readItem(id) {\n'.repeat(40)

/**
 * Restarts with a fresh context every 250 turns, and ends its loop. In each turn of `failsIn`, a `kovo-run` inside the first
 * shell command fails.
 */
export async function recordSyntheticLoop(
  store: Store,
  runId: string,
  turns: number,
  failsIn: ReadonlySet<number> = new Set(),
) {
  let now = Date.now()
  /** Real time spent in the recorder's event writes. */
  let writeMs = 0
  let events = 0
  let bytes = 0
  const sink = {
    event(...[run, kind, message, detail]: Parameters<typeof store.event>) {
      const from = performance.now()
      store.event(run, kind, message, detail)
      writeMs += performance.now() - from
      events += 1
      bytes += Buffer.byteLength(JSON.stringify(detail))
    },
  }
  const file = randomUUID()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const loop = openLoopTimeline(sink as never, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({
    directory: store.directory,
    sessionId: file,
  })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const say = (text: string) =>
    loop.hostMessage({ sessionId: 'root', role: 'user', text: () => text })
  for (let turn = 1; turn <= turns; turn += 1) {
    root.beginTurn(turn)
    if (turn % 250 === 0)
      await root.restart('context_overflow', async () => `# Resuming from checkpoint ${turn / 250}`)
    say(`[host progress] turn ${turn} · open_leads 3 · explores_since_prove 4`)
    if (turn % 5 === 0) say(`Board update:\n${'- lead #5 GET /items/{id}\n'.repeat(8)}`)
    const calls = ['a', 'b'].map(name => ({
      ...{ id: `call_${turn}_${name}`, function: { name: 'bash' } },
    }))
    await root.ask(turn, async () => {
      now += 2_100
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: calls, usage: USAGE }
    })
    for (const call of calls)
      await root.tool(call, async facts => {
        facts.describe(() => ({ kind: 'shell' }))
        now += 400
        if (!failsIn.has(turn) || call !== calls[0]) return { exitCode: 0, text: '' }
        const relayed = {
          builtin: 'kovo-run',
          argv: ['--prove'],
          stdin: undefined,
          save: () => null,
        }
        return root.relayed(relayed, async inner => {
          inner.settle(() =>
            failedWith('ProofScriptError', 'kovo.setup needs a function', 'sandbox_api_misuse'),
          )
          return { exitCode: 1, text: '' }
        })
      })
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn },
      thinking: `Weighing turn ${turn}. ${'The handler may skip the owner check. '.repeat(12)}`,
      text: `The reply of turn ${turn}. ${'I will read the next handler. '.repeat(6)}`,
      entries: calls.map(({ id, function: { name } }) => ({
        ...{ callId: id, tool: name, arguments: { command: `rg -n handler # ${id}` } },
        result: `exit=0\n${TOOL_OUTPUT}`,
      })),
    })
  }
  loop.end.began({ scrub: String, openProofs: () => [] })
  loop.end.stopReason({ reason: 'finished', failure: null, unsettled: () => [] })
  loop.end.results(() => ({ kind: 'unbound' }))
  await transcript.close()
  return { events, bytes, writeMs }
}
