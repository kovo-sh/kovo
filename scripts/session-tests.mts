#!/usr/bin/env node
/**
 * `node scripts/session-tests.mts <test files...>`: `node --test` per file, for a coding session. The files start here at
 * once; when a tests-only machine takes the run, no further file starts here (scripts/lib/session-tests-run.mts).
 *
 * Exit: 0 every file passed, 1 a file failed, 2 usage, 128 + n ended by a signal.
 */
import { runSessionTests } from './lib/session-tests-run.mts'

const files = process.argv.slice(2)
if (files.length === 0 || files.some(f => f.startsWith('-'))) {
  process.stderr.write('usage: node scripts/session-tests.mts <test files...>\n')
  process.exitCode = 2
} else
  process.exitCode = await runSessionTests(files, {
    cwd: process.cwd(),
    env: process.env,
    out: line => process.stdout.write(`${line}\n`),
  })
