/**
 * The lab copy gate as a program of its own (`layer: runtime`): `node main.ts <settings file>` (`settings.ts`), with nothing
 * installed beside it. `kovo` starts it as a service of its stack (`packages/cli/assets/docker-compose-copies.yml`), so far
 * only for Kovo's own tests. The work is done by a process of its own (`serve.ts`), and this one sees how that ends
 * (`watch.ts`).
 *
 * It must run with a restart policy: only a gate that starts again lets a lab go on that a killed one left paused. Its container has
 * a memory limit (`LAB_COPY_GATE_MEMORY_BYTES`); Node's heap must be allowed all of it (`--max-old-space-size`), or Node gives up at
 * about half of it.
 */
import { join } from 'node:path'
import { OOM_COUNTS, watch } from './watch.ts'

const [settingsFile = ''] = process.argv.slice(2)
const args = [...process.execArgv, join(import.meta.dirname, 'serve.ts'), settingsFile]
const { exitCode, why } = await watch(args, OOM_COUNTS)
process.exitCode = exitCode
if (why === 'out_of_memory') {
  // Loaded only now: until the gate was gone, the memory was the gate's.
  const { Journal } = await import('./journal.ts')
  const { readSettings } = await import('./settings.ts')
  new Journal(readSettings(settingsFile).setup.stateDir).ranOutOfMemory()
}
