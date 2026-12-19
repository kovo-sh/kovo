/**
 * A merge gate's reduced fast-test selection travels as a FILE, never as argv. An attested residual
 * (pre-enqueue-tree-attestation.mts `planAttestedGate`) or a FAST_IMPACT_P0 closure (post-merge-full-sweep.mts) runs
 * through `worker-gate.sh --shard 1/1 --shard-files-from <list>`: merge-batch-default-gate stages the list beside the
 * gate, and a remote gate ships it with `pool-scheduler remote-gate --shard-files-from <list>` (scp into the remote
 * temp dir, like the tsc seeds). A list of any length keeps every argv string (`bash -c`, node, ssh) a few hundred
 * bytes, so there is no csv ceiling and no E2BIG (Linux MAX_ARG_STRLEN) for a large residual.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { shellQuote } from './pool-remote-run.mts'

/** worker-gate.sh shard-files grammar (`^tests/[A-Za-z0-9_./,-]+$`) minus the separator: one test path. */
export const SHARD_FILE_RE = /^tests\/[A-Za-z0-9_./-]+$/
/** The list's file name in its local staging dir and in the remote gate temp dir. */
export const SHARD_FILES_LIST_NAME = 'shard-files.txt'

/** `gateCmd` reduced to exactly the tests listed at `listPath` (shard 1/1 keeps every static check, tsc, unwired). */
export function shardFilesGateCmd(gateCmd: string, listPath: string): string {
  return `${gateCmd} --shard 1/1 --shard-files-from ${shellQuote(listPath)}`
}

function checkedList(files: readonly string[], where: string): string[] {
  if (files.length === 0) throw new TypeError(`shard-files list ${where} is empty`)
  const bad = files.find(f => !SHARD_FILE_RE.test(f))
  if (bad !== undefined)
    throw new TypeError(`shard-files list ${where}: unsafe test path ${JSON.stringify(bad)}`)
  return [...files]
}

/** The non-empty, grammar-checked list at `path` (one test per line); throws on anything else. */
export function readShardFilesList(path: string): string[] {
  const lines = readFileSync(path, 'utf8').split('\n')
  return checkedList(
    lines.filter(l => l !== ''),
    path,
  )
}

/** `files` written to `<fresh 0700 dir>/shard-files.txt` under the kovo tmp root; `dispose()` removes the dir. */
export function stageShardFilesList(files: readonly string[]): {
  readonly path: string
  dispose(): void
} {
  const list = checkedList(files, 'to stage')
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-gate-shard-files-'))
  const path = join(dir, SHARD_FILES_LIST_NAME)
  writeFileSync(path, `${list.join('\n')}\n`, { mode: 0o600 })
  return { path, dispose: () => rmSync(dir, { recursive: true, force: true }) }
}
