/** One shard of the `.test.mjs` suites that macOS runs in full too (tests/helpers/mjs-suite-run.ts). */
import { defineMjsSuiteShard } from './helpers/mjs-suite-run.ts'

defineMjsSuiteShard(import.meta.url)
