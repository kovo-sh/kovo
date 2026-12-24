#!/usr/bin/env node
/**
 * Entry point of a lab's `kovo-ext` container: Kovo's one mail catcher, sign-in provider and webhook sink, run from the
 * Kovo server image by the compose override `kovo lab boot` writes (`packages/cli/src/lab-ext.mjs`). Its settings come in
 * `KOVO_LAB_EXT`; in a lab that signs in with Google or Microsoft its lab-CA certificate comes in the file
 * `KOVO_COMPAT_TLS` names. The only argument, for tests, is the folder and `<ip>` it uses instead of the container's.
 */
import { readFileSync } from 'node:fs'
import { LAB_EXT_DIR, LAB_EXT_PIPES } from '../packages/cli/src/lab-ext.mjs'
import {
  labExtConfigSchema,
  labExtTlsSchema,
  startLabExtService,
} from '../src/server/runtime/lab/lab-ext-service.ts'

const [dir = LAB_EXT_DIR, loopback] = process.argv.slice(2)
// The error's own words only: a record may hold a client secret, a code or a mail.
const say = (err: unknown): void =>
  console.error(`kovo-ext: ${err instanceof Error ? err.message : String(err)}`)
const tlsFile = process.env['KOVO_COMPAT_TLS']
const service = await startLabExtService({
  dir,
  bind: loopback ?? '0.0.0.0',
  pipes: loopback === undefined ? LAB_EXT_PIPES : LAB_EXT_PIPES.map(p => ({ ...p, port: 0 })),
  config: labExtConfigSchema.parse(JSON.parse(process.env['KOVO_LAB_EXT'] ?? 'null')),
  tls:
    tlsFile === undefined
      ? null
      : labExtTlsSchema.parse(JSON.parse(readFileSync(tlsFile, 'utf8'))),
  nowMs: Date.now,
  onFailure: err => {
    say(err)
    process.exitCode = 1
    process.kill(process.pid, 'SIGTERM')
  },
  onSaveError: say,
})
const stop = (): void => {
  service.close().then(
    () => process.exit(),
    (err: unknown) => {
      say(err)
      process.exit(1)
    },
  )
}
process.once('SIGTERM', stop)
process.once('SIGINT', stop)
console.info(JSON.stringify({ kovoExt: 'listening', ports: service.ports, tlsPort: service.tlsPort }))
