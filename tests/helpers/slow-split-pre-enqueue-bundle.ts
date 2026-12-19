/**
 * The build-bundle contract the pre-enqueue trim-floor suites (`tests/pre-enqueue-trim-floor-and-deferred-build*.test.ts`)
 * pin: the suite that requires the server bundle, and the bundle path it checks.
 */
import { join } from 'node:path'

export const BUNDLE_TEST = 'tests/cli-mcp-build-hash.test.ts'
export const BUNDLE_FILE = join('build', join('server', 'server.js'))
