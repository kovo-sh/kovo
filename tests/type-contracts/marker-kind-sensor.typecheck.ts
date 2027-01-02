/**
 * Only a sensor the host has can be asked whether it sees into a clone, checked by `tsc` only (type-only; never
 * executed). If `sensorReachesClone` takes any text again, each `@ts-expect-error` goes unused (TS2578).
 */
import { sensorReachesClone } from '../../src/server/verify/coding-prove/prove-sensor-clone-reach.ts'

sensorReachesClone('fs_sentinel')
sensorReachesClone('vfs_access')
// @ts-expect-error a name no sensor has
sensorReachesClone('undeclared')
// @ts-expect-error nor one every object has
sensorReachesClone('toString')
