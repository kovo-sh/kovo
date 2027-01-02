#!/usr/bin/env node
/**
 * The committed text of every compiled `ORACLE_SPEC_REGISTRY` spec (`tests/oracle-spec-registry-split-parity.test.ts`):
 * one file per spec, `tests/fixtures/oracle-specs/<kind>.<name>.txt`, so an edit to a spec is a reviewed diff.
 *
 * The pin is the exact text, never a hash of it: two branches that edit different specs touch different files, and two
 * edits of one spec merge by git's own text merge. For that each file is the spec's JSON, with a line break added inside
 * its strings after every clause and every `\n` escape. JSON strings hold no raw line break, so the added ones are
 * unambiguous and two different specs never render the same text.
 *
 *   node scripts/lib/oracle-spec-snapshots.mts [--write]
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'

const SNAPSHOT_DIR = 'tests/fixtures/oracle-specs'
const SNAPSHOT_ROOT = fileURLToPath(new URL(`../../${SNAPSHOT_DIR}/`, import.meta.url))
const REWRITE = 'run node scripts/lib/oracle-spec-snapshots.mts --write and review the diff'

/** Every snapshot file name and its text, as the current registry compiles it. */
const rendered: ReadonlyMap<string, string> = new Map(
  ORACLE_SPEC_REGISTRY.map(spec => [
    `${spec.kind}.${spec.canonicalName}.txt`,
    `${JSON.stringify(spec, null, 2).replace(/\\n|(?<=[^"\s][.;:,])(?= \S)/g, '$&\n')}\n`,
  ]),
)

const committedFiles = (): string[] =>
  existsSync(SNAPSHOT_ROOT) ? readdirSync(SNAPSHOT_ROOT).sort() : []

/** One line per spec whose committed text is absent or differs, and per snapshot file no spec owns. */
export function checkOracleSpecSnapshots(): string[] {
  const files = new Set(committedFiles())
  const stale = [...rendered].flatMap(([file, text]) => {
    if (!files.has(file)) return [`${SNAPSHOT_DIR}/${file} is missing: ${REWRITE}`]
    const same = readFileSync(join(SNAPSHOT_ROOT, file), 'utf8') === text
    return same ? [] : [`${SNAPSHOT_DIR}/${file} differs from the compiled spec: ${REWRITE}`]
  })
  const orphans = [...files].filter(file => !rendered.has(file))
  return [...stale, ...orphans.map(f => `${SNAPSHOT_DIR}/${f} has no oracle spec: ${REWRITE}`)]
}

if (import.meta.main && process.argv.includes('--write')) {
  mkdirSync(SNAPSHOT_ROOT, { recursive: true })
  for (const file of committedFiles()) if (!rendered.has(file)) rmSync(join(SNAPSHOT_ROOT, file))
  for (const [file, text] of rendered) writeFileSync(join(SNAPSHOT_ROOT, file), text)
  process.stdout.write(`WROTE ${SNAPSHOT_DIR}/\n`)
} else if (import.meta.main) {
  const violations = checkOracleSpecSnapshots()
  if (violations.length === 0) process.stdout.write('PASS oracle spec snapshots\n')
  else process.stderr.write(`FAIL oracle spec snapshots\n${violations.join('\n')}\n`)
  process.exitCode = violations.length === 0 ? 0 : 1
}
