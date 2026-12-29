/**
 * Clears up after the lab copy gate and ends (`layer: runtime`): `node recover.ts <settings file>`, with the same mounts as
 * the gate and only while no gate runs. `kovo down` runs it: a lab that a killed gate left paused goes on, and every copy
 * and all else the gate made is removed, by its journal and by its labels. It exits 0 only when nothing is left.
 */
import { LabCopyGate } from './gate.ts'
import { readSettings } from './settings.ts'

const [settingsFile = ''] = process.argv.slice(2)
await new LabCopyGate(readSettings(settingsFile).setup).recover()
