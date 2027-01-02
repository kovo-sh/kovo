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
import { isErr } from '../core/fx/result.ts'
import { hiddenText, hideSecrets, type HiddenText } from '../core/redact/hidden-text.ts'
import { checkAddresses, type AddressCheck } from '../runtime/lab/lab-shared-names.ts'
import type { Run } from '../store.ts'
import type { ExecutionContext } from './execution-contract.ts'
import { currentRunSecrets } from './run-secrets.ts'

type AddressContext = Pick<ExecutionContext, 'storage' | 'serverPlace'>

/** The run may not send its requests now. The message is for the user, whole. */
export class AddressRefusedError extends Error {
  override readonly name = 'AddressRefusedError'
  /** The message, with the run's secrets hidden: show this one. */
  readonly refusal: HiddenText

  constructor(refusal: HiddenText) {
    super(refusal)
    this.refusal = refusal
  }
}

/** A path a shell takes as one word. Any other is not named in a command. */
// @syntactic-regex: lexer `isShellWord` — characters that no POSIX shell expands, splits or quotes
const isShellWord = (path: string): boolean => /^[\w@%+=:,./-]+$/.test(path)

/**
 * The refusal, in the words that the dashboard and the CLI both show. The CLI also offers the command that a message ends
 * with (`packages/cli/src/rpc.mjs`). When the secrets cannot be read it still shows the names the operator chose, but
 * not what Docker said.
 */
function refusalOf(
  check: Exclude<AddressCheck, { kind: 'own' }>,
  secrets: ReturnType<typeof currentRunSecrets>,
): HiddenText {
  const shown = (name: string) => hideSecrets(name, isErr(secrets) ? [] : secrets.value)
  switch (check.kind) {
    case 'shared': {
      const host = shown(new URL(check.origin).hostname)
      const folder = check.folder === null ? null : shown(check.folder)
      const down =
        folder !== null && isShellWord(folder)
          ? hiddenText`\`kovo lab down --repo ${folder} --json\``
          : hiddenText`\`kovo lab down --json\` in its app folder`
      const why = hiddenText`${shown(check.origin)} can lead to the wrong app, because the lab of ${folder ?? shown(check.lab)}`
      const own = hiddenText`run \`kovo lab boot --force\` for this app, which gives the container an address of its own`
      const stop = hiddenText`stop the other lab, which deletes that lab's data: ${down}`
      return hiddenText`Not started: ${why} has a container named ${host}. Take that address out of the project and ${own}. Or ${stop}`
    }
    case 'unreadable': {
      const reason = isErr(secrets)
        ? hiddenText`the reason is withheld, because the run's persona credentials could not be read to redact it`
        : hideSecrets(check.reason, secrets.value)
      const unknown = hiddenText`whether ${shown(check.origin)} leads to another app's lab`
      return hiddenText`Not started: Kovo could not check ${unknown} (${reason}). Try again when Docker answers.`
    }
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
  const refusal = refusalOf(check, currentRunSecrets(storage, run))
  storage.transaction(() => {
    const current = storage.run(runId)
    if (current.status !== 'running') return
    storage.setStatus(current, 'paused')
    storage.event(runId, 'lab.address_refused', refusal, { kind: check.kind, origin: check.origin })
    storage.message(runId, current.coordinatorId, 'kovo', refusal)
  })
  throw new AddressRefusedError(refusal)
}
