/** The 0600 credential file of a captured persona, as registering one writes it. */
import { writeFileSync } from 'node:fs'
import {
  captureDocumentOf,
  decodeCapture,
} from '../../src/server/boundary/custody/session-snapshot-codec.ts'

export function writeCaptureCredential(path: string, state: unknown, targetOrigin: string): void {
  const document = captureDocumentOf(decodeCapture(state, targetOrigin))
  writeFileSync(path, JSON.stringify(document), { mode: 0o600 })
}
