/** One shard of the `.test.mjs` suites the merge gate runs (tests/helpers/mjs-suite-run.ts). */
import { defineMjsSuiteShard } from './helpers/mjs-suite-run.ts'

defineMjsSuiteShard(import.meta.url)
