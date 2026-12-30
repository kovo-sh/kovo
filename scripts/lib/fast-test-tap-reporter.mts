/**
 * node:test's TAP reporter, for `--test-reporter` (runtime-profile.ts `buildHermeticNodeTestArgs`). One difference: the
 * `# Interrupted while running: <case> at <file:line:column>` lines of a run stopped by SIGTERM are one chunk. node:test
 * exits right after it reports them, and only the write already under way reaches the file: as separate chunks, the first.
 */
import { tap } from 'node:test/reporters'

type Source = Parameters<typeof tap>[0]
type TestEvent = Source extends AsyncIterable<infer E> ? E : never

async function* only(event: TestEvent): AsyncGenerator<TestEvent, void> {
  yield event
}

export default async function* fastTestTap(source: Source): AsyncGenerator<string, void> {
  const events = source[Symbol.asyncIterator]()
  let interrupted: TestEvent | null = null
  async function* untilInterrupted(): AsyncGenerator<TestEvent, void> {
    for (let next = await events.next(); !next.done; next = await events.next()) {
      if (next.value.type === 'test:interrupted') {
        interrupted = next.value
        return
      }
      yield next.value
    }
  }
  yield* tap(untilInterrupted())
  if (interrupted === null) return
  let lines = ''
  for await (const chunk of tap(only(interrupted))) lines += chunk
  yield lines.replace(/^TAP version \d+\n/, '')
  // node:test ends the process next. A reporter that returns before its source ends is an AbortError to node:test.
  while (!(await events.next()).done);
}
