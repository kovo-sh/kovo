/**
 * What an installation gives the lab copy gate (`layer: runtime`): one JSON file with exactly these texts, for the gate
 * (`main.ts`) and for the program that clears up after one (`recover.ts`). `kovo` writes it (`packages/cli/src/lab-copy-gate.mjs`).
 *
 *   host, port      where it takes requests, on the network it shares with the server alone
 *   socketPath      the engine's socket
 *   recordFile      the record of the labs Kovo booted, mounted read-only (`lab-record.ts`)
 *   stateDir        a folder on a volume of its own, for its journal
 *   helperImage     the pinned Node image its own containers run
 *   egressFile      the file `lab-egress/gate.mjs`
 *   reachNetwork    the internal network the server reaches copies on
 */
import { readFileSync, statfsSync } from 'node:fs'
import { freemem } from 'node:os'
import type { GateSetup } from './gate.ts'
import { asRecord, asText } from './refusal.ts'
import type { Log } from './workshop.ts'

export interface GateSettings {
  readonly host: string
  readonly port: number
  readonly setup: GateSetup
}

/** One JSON line. It may quote the engine or a lab's database, so it goes to the gate's own log and nowhere else. */
const log: Log = (event, err) => {
  const causes = err instanceof AggregateError ? err.errors.map(String) : []
  process.stderr.write(`${JSON.stringify({ kovoCopyGate: event, error: String(err), causes })}\n`)
}

/** Bytes free on the disk that holds `folder`. */
function freeOn(folder: string): number {
  const { bavail, bsize } = statfsSync(folder)
  return bavail * bsize
}

export function readSettings(file: string): GateSettings {
  const settings = asRecord(JSON.parse(readFileSync(file, 'utf8')))
  const setting = (name: string): string => {
    const value = asText(settings[name])
    if (value !== '') return value
    throw new Error(`the settings of the lab copy gate name no ${name}`)
  }
  return {
    host: setting('host'),
    port: Number(setting('port')),
    setup: {
      socketPath: setting('socketPath'),
      recordFile: setting('recordFile'),
      stateDir: setting('stateDir'),
      helperImage: setting('helperImage'),
      egressProgram: readFileSync(setting('egressFile'), 'utf8'),
      reachNetwork: setting('reachNetwork'),
      // What the machine could still give (`MemAvailable`): a container sees the memory of its engine's machine here.
      freeMemory: freemem,
      // The journal is on a volume, and so is the data of every copy.
      freeDisk: () => freeOn(setting('stateDir')),
      log,
    },
  }
}
