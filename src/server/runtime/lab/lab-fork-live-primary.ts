/**
 * The ONE live-primary snapshot of a cloned database server (`layer: runtime`), read by every engine's
 * `ClonedServerAdapter` (`lab-fork-pg-server.ts`, `lab-fork-mysql-server.ts`): which binary the live server runs and
 * every setting it was started with, in the server's own argv grammar. Each adapter then drops what its clone owns.
 *
 * PID 1 must be the server itself. An `--init` / supervisor PID 1 hides the server's flags, so the snapshot throws: a
 * clone started without them would silently be a different server.
 */
import { posix } from 'node:path'

export interface LivePrimarySnapshot {
  /** The server binary as the live container started it (`argv[0]`). */
  readonly serverBin: string
  /** The live settings as server arguments: its config files' first, then its command line's (the last one wins). */
  readonly args: readonly string[]
}

/** Snapshot `container`'s server, one of `serverBins`; `configArgs` reads its config files' settings as arguments. */
export async function snapshotLivePrimary(input: {
  readonly run: (argv: string[]) => Promise<string>
  readonly container: string
  readonly serverBins: readonly string[]
  /** Told how PID 1 was started: its command line may name the config files itself. */
  readonly configArgs: (started: LivePrimarySnapshot) => Promise<readonly string[]>
}): Promise<LivePrimarySnapshot> {
  const { container, serverBins } = input
  const argv = (await input.run(['exec', container, 'cat', '/proc/1/cmdline'])).split('\u0000')
  if (argv.at(-1) === '') argv.pop()
  const [serverBin = '', ...args] = argv
  if (!serverBins.includes(posix.basename(serverBin)))
    throw new Error(
      `lab fork server: PID 1 of ${container} is ${JSON.stringify(serverBin)}, not ${serverBins.join(' / ')}: ` +
        'an init or supervisor wrapper hides the live server flags',
    )
  return { serverBin, args: [...(await input.configArgs({ serverBin, args })), ...args] }
}
