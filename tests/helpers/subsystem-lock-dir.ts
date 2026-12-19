/**
 * One private shared-subsystem-lock dir per test process (scripts/lib/subsystem-bot-lock.mts). Import it FIRST: ESM
 * evaluates it before the importing module's body, so every env spread from `process.env` afterwards (and every
 * spawned child) locks here, never in `~/.config/kovo/subsystem-locks` where parallel test files sharing fixture paths
 * would hold each other's keys. Removed at process exit.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export const SUBSYSTEM_LOCK_DIR = mkdtempSync(join(tmpdir(), 'kovo-subsystem-locks-'))
process.env.KOVO_SUBSYSTEM_LOCK_DIR = SUBSYSTEM_LOCK_DIR
process.on('exit', () => rmSync(SUBSYSTEM_LOCK_DIR, { recursive: true, force: true }))
