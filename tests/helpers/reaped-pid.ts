/**
 * A pid no process holds: a child spawned and reaped synchronously. Fake dispatches return it so anything keyed on
 * their PID liveness (a process-table owner, a handed-over lock) is stale once the round is over; a literal pid (e.g.
 * 4242) can name a live process or thread on the gate host.
 */
import { spawnSync } from 'node:child_process'

export const REAPED_PID: number = spawnSync(process.execPath, ['-e', '']).pid!
