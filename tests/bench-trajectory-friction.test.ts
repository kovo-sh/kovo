import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { ProveAdoptUnusableResponseError } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createSdkFrictionCollector } from '../scripts/lib/bench-trajectory-friction.mts'

const { sanitizeCode } = (await import('../scripts/lib/sqlite-funnel-reader.mjs' as string)) as {
  sanitizeCode: (value: unknown) => string | null
}

const COMMAND = 'kovo-run --prove <<EOF\nawait kovo.http("org_a", "/x")\nEOF'

function scriptErrorKeys(hints: readonly string[]): readonly { reason: string; count: number }[] {
  const friction = createSdkFrictionCollector(sanitizeCode)
  const parsed = parseCodingSwarmCommand(COMMAND, undefined)
  hints.forEach((hint, i) =>
    friction.observe({
      turnId: `w1#${i}`,
      command: COMMAND,
      parsed,
      kovoRun: null,
      result: { exit: 1, body: JSON.stringify({ errorClass: 'script_error', hint }) },
    }),
  )
  return friction.summary().scriptError.byReason.map(({ reason, count }) => ({ reason, count }))
}

const rendered = (problem: string, prefixed = true): string => {
  const e = new ProveAdoptUnusableResponseError(problem)
  return `${prefixed ? `${e.reasonCode}: ` : ''}${e.name}: ${e.message} (line 3)`
}

test('host-prefixed kovo.adopt errors retain class, throw site and distinct problem text', () => {
  const keys = scriptErrorKeys([
    rendered(
      'kovo.adopt: ex_7f3a9c answered HTTP 404, not 2xx (status=404); check res.status before adopting',
    ),
    rendered(
      'kovo.adopt: ex_0b11d2 answered HTTP 404, not 2xx (status=404); check res.status before adopting',
      false,
    ),
    rendered(
      "kovo.adopt: ex_51aa0e names no adoptable created Location (status=200); from: 'location' needs",
    ),
    rendered(
      'kovo.adopt: ex_9e0c41 response is not JSON (Content-Type: text/html); a server-rendered page',
    ),
  ])
  assert.deepEqual(keys, [
    { reason: 'ProveAdoptUnusableResponseError:kovo.adopt:answered_HTTP_404_not', count: 2 },
    { reason: 'ProveAdoptUnusableResponseError:kovo.adopt:names_no_adoptable', count: 1 },
    { reason: 'ProveAdoptUnusableResponseError:kovo.adopt:response_is_not_JSON', count: 1 },
  ])
  for (const { reason } of keys)
    assert.ok(reason.length <= 64 && sanitizeCode(reason) === reason, reason)
})

test('non-SDK exceptions keep the Name:message_slug key, whole words within the code ceiling', () => {
  assert.deepEqual(
    scriptErrorKeys([
      "TypeError: Cannot read properties of undefined (reading 'persona') (line 4)",
      'ReferenceError: File is not defined (at script line 2)',
      'RangeError: averyveryveryverylongidentifierwordthatneverfitsinsidethecodebudget beyond the remaining code budget here',
    ]),
    [
      { reason: 'RangeError', count: 1 },
      { reason: 'ReferenceError:File_is_not_defined', count: 1 },
      { reason: 'TypeError:Cannot_read_properties_of_undefined_reading_persona', count: 1 },
    ],
  )
})
