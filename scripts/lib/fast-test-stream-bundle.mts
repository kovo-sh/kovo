/**
 * The production bundle of a `run-fast-tests.sh --files-stream --json` run (a pre-enqueue shard's checkout, which no
 * gate prebuilt). The pool keeps running while the build does: a batch whose files need the bundle joins the queue
 * once it exists, and nothing already queued waits for it.
 */
import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import {
  bundleMissingFor,
  dropForeignBundle,
  PRODUCTION_BUNDLE,
  stampBundle,
} from './production-bundle.mts'

export { dropForeignBundle }

/** `npm run build` failed on the tree (exit 1, or exit 0 without the bundle): the run's refusal, not a fault. */
export class BundleBuildError extends Error {}

/** Build the bundle when it is missing and a file of `tests` may consume it. A killed / unspawnable build rethrows. */
export async function buildBundleFor(root: string, tests: readonly string[]): Promise<void> {
  if (!bundleMissingFor(root, tests)) return
  const { error, output } = await new Promise<{ error: Error | null; output: string }>(res =>
    execFile('npm', ['run', 'build'], { cwd: root, maxBuffer: 64 << 20 }, (err, stdout, stderr) =>
      res({ error: err, output: `${stderr}\n${stdout}` }),
    ),
  )
  if (error && (error as { code?: unknown }).code !== 1) throw error
  if (error || !existsSync(join(root, PRODUCTION_BUNDLE)))
    throw new BundleBuildError(
      `npm run build did not produce the production server bundle\n${output.trim()}`,
    )
  stampBundle(root)
}
