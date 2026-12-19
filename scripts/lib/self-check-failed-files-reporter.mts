/**
 * `node --test` reporter for `scripts/worker-self-check.sh`'s impacted-test step: prints every failing test FILE
 * once (repo-relative, sorted), one per line, so the self-check summary names all of them, not just the last lines of
 * the spec log. A `todo` failure never fails a run and is not listed. Used beside the spec reporter:
 *
 *   node --test --test-reporter=spec --test-reporter-destination=stdout \
 *     --test-reporter=./scripts/lib/self-check-failed-files-reporter.mts --test-reporter-destination=<file> <tests...>
 */
import { relative } from 'node:path'

interface TestEvent {
  readonly type: string
  readonly data?: { readonly file?: string; readonly todo?: unknown }
}

export default async function* failedFilesReporter(
  source: AsyncIterable<TestEvent>,
): AsyncGenerator<string> {
  const failed = new Set<string>()
  for await (const event of source) {
    if (event.type !== 'test:fail' || !event.data?.file) continue
    if (event.data.todo !== undefined && event.data.todo !== false) continue
    failed.add(relative(process.cwd(), event.data.file))
  }
  for (const file of [...failed].sort()) yield `${file}\n`
}
