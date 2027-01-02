/**
 * No request of a run goes out while an address of it can lead to another app's lab: what Kovo then saw there, it would
 * report as this app's behaviour. {@link requireOwnAddresses} is asked at the start of every task that sends a run's requests
 * (sign-in, scan session, verification, retest), whoever started it, and by the RPC that starts one, so that the caller
 * gets the refusal as its answer.
 */
import { isLabProject } from '../../domain/project-inputs.ts'
import { assertNever } from '../../shared/run-status.ts'
import { provenanceOriginsFor } from '../core/scope/policy.ts'
import { projectLabVendorRoutes } from '../boundary/custody/lab-vendor-routes.ts'
import { matchLabVendorHost } from '../boundary/egress/lab-vendor-route.ts'
import { redact } from '../redact.ts'
import { checkAddresses, type AddressCheck } from '../runtime/lab/lab-shared-names.ts'
import type { Run } from '../store.ts'
import type { ExecutionContext } from './execution-contract.ts'

type AddressContext = Pick<ExecutionContext, 'storage' | 'serverPlace'>

/** The run may not send its requests now. The message is for the user, whole. */
export class AddressRefusedError extends Error {
  override readonly name = 'AddressRefusedError'
}

/** A path a shell takes as one word. Any other is not named in a command. */
// @syntactic-regex: lexer `isShellWord` — characters that no POSIX shell expands, splits or quotes
const isShellWord = (path: string): boolean => /^[\w@%+=:,./-]+$/.test(path)

/**
 * The refusal, in the words that the dashboard and the CLI both show. The CLI also offers the command that a message ends
 * with (`packages/cli/src/rpc.mjs`).
 */
function refusalOf(check: Exclude<AddressCheck, { kind: 'own' }>): string {
  switch (check.kind) {
    case 'shared': {
      const { origin, lab, folder } = check
      const down =
        folder !== null && isShellWord(folder)
          ? `\`kovo lab down --repo ${folder} --json\``
          : '`kovo lab down --json` in its app folder'
      return (
        `Not started: ${origin} can lead to the wrong app, because the lab of ${folder ?? lab} has a ` +
        `container named ${new URL(origin).hostname}. Take that address out of the project and run \`kovo lab boot --force\` ` +
        "for this app, which gives the container an address of its own. Or stop the other lab, which deletes that lab's " +
        `data: ${down}`
      )
    }
    case 'unreadable':
      return (
        `Not started: Kovo could not check whether ${check.origin} leads to another app's lab ` +
        `(${redact(check.reason)}). Try again when Docker answers.`
      )
    default:
      return assertNever(check)
  }
}

/** Every origin the run's requests may name: those of its scope, and where its test accounts sign in. */
function originsOf({ storage }: AddressContext, run: Run): string[] {
  const signIn = storage.boundaryRows
    .listProjectPersonaRows(run.projectId)
    .filter(persona => run.approvedPersonaIds.includes(persona.id))
    .flatMap(({ originAllowlist, loginConfig }) => [
      ...originAllowlist,
      ...(loginConfig?.idpOrigins ?? []),
      ...(loginConfig?.loginUrl ? [loginConfig.loginUrl] : []),
    ])
  const scope = provenanceOriginsFor(storage.scopePolicy(run))
  // A faked vendor host goes to the gate of the project's own lab, not to Docker's lookup.
  const vendors = projectLabVendorRoutes(storage, run.projectId)
  const looked = [...scope, ...signIn]
    .flatMap(url => URL.parse(url) ?? [])
    .filter(url => matchLabVendorHost(vendors, url).kind === 'not_vendor')
  return [...new Set(looked.map(url => url.origin))]
}

/** Throws an {@link AddressRefusedError}, and pauses a run that is under way, unless each address of the run leads to its own app. */
export async function requireOwnAddresses(
  ctx: AddressContext,
  runId: string,
  signal: AbortSignal,
): Promise<void> {
  const { storage } = ctx
  const run = storage.run(runId)
  // The egress guard connects a public project to public addresses only, and a lab's container has none.
  if (!isLabProject(storage.project(run.projectId))) return
  const input = {
    dataDir: storage.directory,
    projectId: run.projectId,
    origins: originsOf(ctx, run),
  }
  const check = await checkAddresses(ctx.serverPlace, input, signal)
  if (check.kind === 'own') return
  const refusal = refusalOf(check)
  storage.transaction(() => {
    const current = storage.run(runId)
    if (current.status !== 'running') return
    storage.setStatus(current, 'paused')
    storage.event(runId, 'lab.address_refused', refusal, { kind: check.kind, origin: check.origin })
    storage.message(runId, current.coordinatorId, 'kovo', refusal)
  })
  throw new AddressRefusedError(refusal)
}
