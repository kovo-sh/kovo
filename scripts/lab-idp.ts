#!/usr/bin/env node
/**
 * Entry point of a lab's `kovo-idp` service: Kovo's fake sign-in provider, run from the Kovo server image by the
 * compose override `kovo lab boot` writes (`packages/cli/src/lab-idp.mjs`). Its settings come in `KOVO_LAB_IDP` and its
 * lab-CA certificate in the file `KOVO_COMPAT_TLS` names; it has no other input.
 */
import { readFileSync } from 'node:fs'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import { labIdpTlsSchema, startLabIdp } from '../src/server/runtime/lab/lab-idp-server.ts'

const config = labIdpConfigSchema.parse(JSON.parse(process.env['KOVO_LAB_IDP'] ?? 'null'))
const tls = labIdpTlsSchema.parse(
  JSON.parse(readFileSync(process.env['KOVO_COMPAT_TLS'] ?? '', 'utf8')),
)
const { port } = await startLabIdp(config, tls, Date.now)
console.info(`kovo-idp: serving ${tls.hosts.join(', ')} on port ${port}`)
