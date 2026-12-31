/**
 * `node --import <this file> <test>`: `fsyncSync` returns at once. What it is for, that a file outlives a power cut, no test
 * can see; a Mac's drive takes some 6 ms for each, and the CLI forces every small state file it writes. The merge gate runs
 * each `.test.mjs` file this way (`mjs-suite-run.ts`), with its temp folders in memory on Linux and on the drive on a Mac.
 */
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'

fs.fsyncSync = () => {}
syncBuiltinESMExports()
