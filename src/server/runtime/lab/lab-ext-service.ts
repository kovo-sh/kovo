/**
 * The program of a booted lab's `kovo-ext` container (`scripts/lab-ext.ts`): Kovo's one mail catcher, sign-in provider and
 * webhook sink, up for as long as the lab is. Everything lives in one folder of Kovo's data volume, which the Kovo server
 * sees too:
 *
 *   ext-host-state.json   the records (`lab-external-host.ts`), saved on every change and kept across restarts
 *   <service>.sock        where the front (`packages/cli/assets/lab-ext/front.mjs`) sends each connection
 *   lease.sock            where a scan asks for the records (`lab-ext-lease.ts`)
 *
 * Lending: a scan's proofs read the records synchronously and need them stamped by the scan's own clock, so one process
 * holds them at a time. A scan connects to `lease.sock`; the service saves and closes its host and answers `granted`; the
 * scan loads the same file and serves the same sockets. When the scan sends a line back, or dies, the service loads the file,
 * serves again and only then ends the connection, so the next scan never finds the records in transit. A second scan is
 * answered `busy`. The front keeps every name and port open throughout, and holds a new connection while the sockets
 * change hands.
 */
import { existsSync } from 'node:fs'
import { chmod, rm } from 'node:fs/promises'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import { z } from 'zod'
import { startLabExtFront } from '../../../../packages/cli/assets/lab-ext/front.mjs'
import type { FrontConfig } from '../../../../packages/cli/assets/lab-ext/front.mjs'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_OIDC_ISSUER } from '../../../domain/lab-vendor-routes.ts'
import { LAB_IDP_TOKEN_LIFETIME_SEC } from '../../core/budgets/run-safety-budgets-lab.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import { listenDisposableStream } from '../disposable-handles.ts'
import { LAB_EXT_LEASE_SOCKET, LAB_EXT_STATE_FILE } from './lab-ext-lease.ts'
import type { LabExtLeaseAnswer } from './lab-ext-lease.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'
import { labIdpConfigSchema } from './lab-idp-config.ts'

/** `KOVO_LAB_EXT` (`packages/cli/src/lab-ext.mjs`). */
export const labExtConfigSchema = z.strictObject({ signIn: labIdpConfigSchema.nullable() })
/** The file `kovo-trust` hands the service when the lab signs in with Google or Microsoft (`lab-egress.mjs`). */
export const labExtTlsSchema = z.strictObject({
  port: z.number().int().min(0).max(65535),
  hosts: z.array(z.string().min(1)).min(1),
  cert: z.string().min(1),
  key: z.string().min(1),
})

export interface LabExtServiceInput {
  readonly dir: string
  readonly config: z.infer<typeof labExtConfigSchema>
  readonly tls: z.infer<typeof labExtTlsSchema> | null
  readonly pipes: FrontConfig['pipes']
  readonly bind: string
  readonly nowMs: () => number
  /** The service cannot go on: the records could not be handed over, loaded or served. */
  readonly onFailure: (err: unknown) => void
  /** One save failed; the next change saves again. */
  readonly onSaveError: (err: unknown) => void
}

export interface LabExtService {
  /** In `pipes` order. */
  readonly ports: readonly number[]
  readonly tlsPort: number | null
  close(): Promise<void>
}

/**
 * Who has the records. `closing` (the service was asked to stop) is independent of that: it only decides whether records
 * that come back are served again.
 */
type Records =
  | { readonly phase: 'serving'; readonly host: LabExternalServicesHost; readonly closing: boolean }
  /** Promised to a scan. Stays here when `host` could not be closed, so that a stop closes and saves it once more. */
  | { readonly phase: 'lending'; readonly host: LabExternalServicesHost; readonly closing: boolean }
  /** A scan holds them, or they could not be loaded back. */
  | { readonly phase: 'lent'; readonly closing: boolean }
  /** Back from a scan after the service was asked to stop: only the file is left. */
  | { readonly phase: 'withdrawn'; readonly closing: true }

export async function startLabExtService(input: LabExtServiceInput): Promise<LabExtService> {
  const { dir, nowMs, onFailure, onSaveError } = input
  const statePath = join(dir, LAB_EXT_STATE_FILE)
  const runtime = { statePath, socketDir: dir, loopback: 'disabled', nowMs } as const
  const serve = async (host: LabExternalServicesHost): Promise<LabExternalServicesHost> => {
    await host.start()
    host.persistOnChange(onSaveError)
    return host
  }
  const first = existsSync(statePath)
    ? await LabExternalServicesHost.load(runtime)
    : await LabExternalServicesHost.create(
        {
          issuer: LAB_OIDC_ISSUER,
          tokenLifetimeSec: LAB_IDP_TOKEN_LIFETIME_SEC,
          captureBudgetBytes: CAPTURED_WIRE_VAULT_MAX_BYTES,
        },
        runtime,
      )
  first.applySignIn(input.config.signIn)
  await first.persist()
  let records: Records = { phase: 'serving', host: await serve(first), closing: false }

  // One hand-over at a time, in the order the lease connections opened and ended.
  let step: Promise<void> = Promise.resolve()
  const then = (next: () => Promise<void>): void => void (step = step.then(next).catch(onFailure))
  const answer = (socket: Socket, kind: LabExtLeaseAnswer['kind']): void =>
    void socket.write(`${JSON.stringify({ kind })}\n`)
  const scope = new RunScope()
  const onLease = (socket: Socket): void => {
    // A holder that dies resets the connection; `close` follows and takes the records back.
    socket.on('error', () => undefined)
    switch (records.phase) {
      case 'lending':
      case 'lent':
        answer(socket, 'busy')
        socket.resume().end()
        return
      case 'serving': {
        const { host } = records
        records = { ...records, phase: 'lending' }
        then(async () => {
          await host.close()
          records = { phase: 'lent', closing: records.closing }
          answer(socket, 'granted')
        })
        break
      }
      case 'withdrawn':
        records = { phase: 'lent', closing: true }
        then(async () => answer(socket, 'granted'))
        break
      default:
        assertNever(records)
    }
    const takeBack = (): void => {
      socket.off('data', takeBack).off('close', takeBack)
      then(async () => {
        if (!records.closing) {
          const host = await serve(await LabExternalServicesHost.load(runtime))
          // The stop may have come meanwhile; it waits for this step and closes `host`.
          records = { phase: 'serving', host, closing: records.closing }
        } else if ('host' in records) records = { ...records, phase: 'serving' }
        else records = { phase: 'withdrawn', closing: true }
        socket.end()
      })
    }
    // The holder says nothing until it hands back, so its first word is that.
    socket.once('data', takeBack)
    socket.once('close', takeBack)
  }
  const leasePath = join(dir, LAB_EXT_LEASE_SOCKET)
  await rm(leasePath, { force: true })
  await listenDisposableStream(scope, onLease, { socketPath: leasePath })
  await chmod(leasePath, 0o600)

  const front = await startLabExtFront({
    dir,
    bind: input.bind,
    pipes: input.pipes,
    tls: input.tls && { ...input.tls, socket: 'oidc.sock' },
    missing: 'wait',
  })
  return {
    ports: front.ports,
    tlsPort: front.tlsPort,
    close: async () => {
      records = { ...records, closing: true }
      await front.close()
      await scope.dispose()
      await step
      if ('host' in records) await records.host.close()
    },
  }
}
