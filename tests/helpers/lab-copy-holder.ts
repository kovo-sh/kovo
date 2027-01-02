/**
 * A server that has a copy of a lab and runs on until it is killed, for `installed-lab-copies-left.test.ts`:
 *
 *   node lab-copy-holder.ts <the lab and its gate, as JSON> <state dir>
 */
import { InstalledLabCopies } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import type { InstalledLab } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'

const [at = '', stateDir = ''] = process.argv.slice(2)
const copies = new InstalledLabCopies(60_000, stateDir)
const port = copies.portFor('run-of-holder', JSON.parse(at) as InstalledLab)
const { kind } = await port.forkability(new AbortController().signal)
process.stdout.write(`${kind}\n`)
// It ends with the test that started it, if nobody kills it before.
process.stdin.resume()
