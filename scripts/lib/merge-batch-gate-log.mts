/**
 * Gate-log read for the MAIN_RED classifier (merge-batch-main-red.mts `classify`): an absent path, an unreadable
 * file (EACCES, EISDIR, ENOENT) or an empty log proves nothing about blame, so it is a distinct `unknown` state the
 * caller turns into MAIN_RED_UNKNOWN (GATE_UNAVAILABLE no_verdict), never a fall-through to branch blame.
 */
import { readFileSync } from 'node:fs'

export type GateLogRead =
  | { readonly kind: 'log'; readonly text: string }
  | { readonly kind: 'unknown'; readonly why: string }

export function readGateLog(logPath: string): GateLogRead {
  if (!logPath) return { kind: 'unknown', why: 'gate log path absent' }
  let text: string
  try {
    text = readFileSync(logPath, 'utf8')
  } catch (err) {
    return { kind: 'unknown', why: `gate log unreadable (${(err as Error).message})` }
  }
  return text.trim()
    ? { kind: 'log', text }
    : { kind: 'unknown', why: `gate log empty (${logPath})` }
}
