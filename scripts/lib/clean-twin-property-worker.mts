/**
 * `worker_threads` body of the seeded clean-twin property fuzzer (`clean-twin-property-fuzzer.mts`): runs its world
 * range over the seeds it received through `workerData` (no disk reads) and posts one `PropertyShard` back.
 */
import { parentPort, workerData } from 'node:worker_threads'

import { runWorldRange, type PropertyJob } from './clean-twin-property-fuzzer.mts'

if (parentPort === null) throw new Error('clean-twin-property-worker runs only as a worker thread')
parentPort.postMessage(runWorldRange(workerData as PropertyJob))
