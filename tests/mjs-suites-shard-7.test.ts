/**
 * One shard of the `.test.mjs` suites that macOS runs in full too (tests/helpers/mjs-suite-run.ts). None of them waits for the
 * drive to store a file: `no-forced-disk-writes-preload.mjs`.
 */
import { defineMjsSuiteShard } from './helpers/mjs-suite-run.ts'

defineMjsSuiteShard(import.meta.url)
