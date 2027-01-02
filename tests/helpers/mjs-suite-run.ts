/**
 * Runs the `.test.mjs` files in the merge gate. The gate's own runner, test selection and failure parsing know `.test.ts`
 * only, and a rename needs types these files never had. So each `tests/mjs-suites-shard-<k>.test.ts` runs its share, and
 * `tests/mjs-suites-linux-<k>.test.ts` the ones that need Linux (scripts/lib/mjs-suite-shards.mts): one Node process per file, reported
 * as a case named after the file.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { linuxOnlyReason, mjsSuitesOfShard } from '../../scripts/lib/mjs-suite-shards.mts'
import { spawnTetheredAsync, type SpawnAsyncResult } from './spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
/** Files of one shard that run at once: they mostly wait on their own children. */
const CONCURRENCY = 3
/**
 * Holds every command the CLI starts in these files to the length Windows takes, and every answer it gives with `--json` to
 * the contract. And no file waits for the drive.
 */
const PRELOADS = [
  './windows-command-line-preload.mjs',
  './agent-contract-preload.mjs',
  './no-forced-disk-writes-preload.mjs',
].map(file => new URL(file, import.meta.url).href)

/**
 * A suite with this header line runs without Node's compile cache. Node names an entry after the path of the module, so a suite
 * that loads copies of the CLI from temp folders writes one per module and copy, which nothing ever reads again.
 */
const NO_COMPILE_CACHE = /^\/\/ @no-compile-cache: \S/m

/**
 * `node <file>` from `root`, with {@link PRELOADS}. Not `node --test`, which counts a file without cases as one passing test. Without the parent's
 * test context, which would change what the file reports. It ends with this process, also when that is killed and when the file
 * itself is stuck in a `spawnSync`, where no timer of its own would run.
 */
export function runMjsSuite(
  t: Pick<TestContext, 'after' | 'signal'>,
  file: string,
  root: string = ROOT,
): Promise<SpawnAsyncResult> {
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env
  if (NO_COMPILE_CACHE.test(readFileSync(join(root, file), 'utf8')))
    env.NODE_DISABLE_COMPILE_CACHE = '1'
  const preloads = PRELOADS.flatMap(url => ['--import', url])
  const args = [...preloads, '--test-reporter=tap', file]
  return spawnTetheredAsync(t, process.execPath, args, { cwd: root, env, signal: t.signal })
}

/**
 * Each failed case of a TAP report with the first line of its error. The gate's summary shows only the head of a failure,
 * and a TAP report opens with the cases that passed.
 */
export function failedMjsCases(tap: string): string[] {
  const lines = tap.split('\n').map(l => l.trim())
  return lines.flatMap((line, i) => {
    if (!line.startsWith('not ok ')) return []
    const block = lines.slice(i + 1, lines.indexOf('...', i + 1))
    const at = block.findIndex(l => l.startsWith('error:'))
    const inline = (block[at] ?? '').slice('error:'.length).trim()
    return [`${line}: ${inline.startsWith('|') ? (block[at + 1] ?? '') : inline}`]
  })
}

/** The file passed and really ran cases: an empty or skipped file is a failure, never a pass. */
export function assertMjsSuitePassed(file: string, r: SpawnAsyncResult): void {
  const output = `${r.stdout}\n${r.stderr}`
  const failed = failedMjsCases(r.stdout).join('\n')
  const how = `${file} failed (status ${r.status}, signal ${r.signal}):\n${failed}`
  assert.equal(r.status, 0, `${how}\n${output}`)
  const passed = Number(/^# pass (\d+)$/m.exec(r.stdout)?.[1] ?? 0)
  assert.ok(passed > 0, `${file} ran no case:\n${output}`)
}

/**
 * Settles the case `t` of one suite. A suite that left cases out on another system than Linux is a skipped case, not a passed
 * one: the merge gate runs a file on a Linux machine too when a Mac skipped cases of it (scripts/lib/tests-only-failures.mts),
 * and all it sees of a suite is this one case.
 */
export function settleMjsSuite(
  t: Pick<TestContext, 'skip'>,
  file: string,
  r: SpawnAsyncResult,
  platform: NodeJS.Platform = process.platform,
): void {
  assertMjsSuitePassed(file, r)
  const left = Number(/^# skipped (\d+)$/m.exec(r.stdout)?.[1] ?? 0)
  if (platform !== 'linux' && left > 0)
    t.skip(`${left} case(s) cannot run on ${platform}: give the file a // @linux-only line`)
}

export function defineMjsSuiteShard(shardFileUrl: string): void {
  const shard = relative(ROOT, fileURLToPath(shardFileUrl))
  describe(`${shard}: its .test.mjs files`, { concurrency: CONCURRENCY }, () => {
    for (const file of mjsSuitesOfShard(ROOT, shard))
      test(file, async t => {
        // At once and with its reason: some of these wait for ever on another system.
        const needsLinux = linuxOnlyReason(ROOT, file)
        if (needsLinux !== null) assert.equal(process.platform, 'linux', `${file}: ${needsLinux}`)
        settleMjsSuite(t, file, await runMjsSuite(t, file))
      })
  })
}
