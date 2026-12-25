/** The 0600 credential file of a captured persona, as registering one writes it. */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname } from 'node:path'
import {
  captureDocumentOf,
  decodeCapture,
} from '../../src/server/boundary/custody/session-snapshot-codec.ts'

export function writeCaptureCredential(path: string, state: unknown, targetOrigin: string): void {
  const document = captureDocumentOf(decodeCapture(state, targetOrigin))
  writeFileSync(path, JSON.stringify(document), { mode: 0o600 })
}

/**
 * A refused refresh committed nothing: the registered credential file is as {@link writeCaptureCredential} wrote it, and
 * no session, retired-needle or staging file (all named after the credential) sits beside it.
 */
export function assertCaptureNotRefreshed(
  path: string,
  state: object,
  targetOrigin: string,
  label: string,
): void {
  const name = basename(path)
  const written = readdirSync(dirname(path)).filter(file => file.startsWith(name))
  assert.deepEqual(written, [name], label)
  const document = JSON.parse(readFileSync(path, 'utf8'))
  const registered = decodeCapture({ ...state, capturedAt: document.capturedAt }, targetOrigin)
  assert.deepEqual(document, JSON.parse(JSON.stringify(captureDocumentOf(registered))), label)
}
