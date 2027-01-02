/**
 * Lab sign-in identity providers (`domain/lab-sign-in.ts`): the outside origin a lab app's own sign-in widget signs
 * users in at (a lab running Clerk in test mode signs in at its development app's Frontend API).
 *
 * - Registration (`registerLabSignInProvider`, called by `kovo lab boot`): only for a local-lab project, and the
 *   origin is derived here from the vendor's publishable key, so no hand-typed origin ever becomes a provider.
 * - Persona admission (`admitPersonaSignInOrigins`): a credential-login persona's `loginConfig.idpOrigins` holds only
 *   registered providers; a persona that names none gets every provider the project's lab registered. R4-H-3 scope
 *   admission of `originAllowlist` (`vault-scope-anchors.ts`) is untouched: a provider is never a credential origin.
 * - Sign-in (`personaSignIn`): the persona's providers that are still registered, as auth-only origins the sign-in
 *   browser may navigate and submit to, their declared asset origins (subresource loads only), plus the vendor's
 *   documented development email code when it applies. A Clerk development instance has a second address, the hosted
 *   sign-in page an app may redirect to: it follows from the registered origin and from nothing else, under the same
 *   limits, and is never stored, so nobody can ask for it by name.
 * - Listed hosts: the outside hosts the lab file names (`externalServices`), which every boot registers with the lab's
 *   routes. They are asset origins too, under the narrower rule of `sign-in-listed-hosts.ts`.
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import type {
  LabGateway,
  LabPublicHeader,
  LabSignInProvider,
  LabVendorRoutes,
  PersonaLoginConfig,
  registerLabSignInProviderSchema,
} from '../../../domain.ts'
import type { z } from 'zod'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { isMailSignIn } from '../../../domain.ts'
import { labMailboxPort, type LabMailbox } from '../../core/ports/lab-mail.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { labPublicHeadersOf, projectLabGateway } from './lab-gateway.ts'
import { projectLabVendorRoutes } from './lab-vendor-routes.ts'

/** Clerk development publishable keys: `pk_test_` + base64 of `<frontend-api-host>$`. */
const CLERK_DEV_KEY_PREFIX = 'pk_test_'
/** The host suffix of every Clerk development instance's Frontend API. */
const CLERK_DEV_FRONTEND_SUFFIX = '.clerk.accounts.dev'
/** The host suffix of the same instance's hosted sign-in page (its Account Portal). */
const CLERK_DEV_HOSTED_SUFFIX = '.accounts.dev'
/** The subaddress Clerk development instances treat as a test email address. */
const CLERK_TEST_EMAIL_TAG = '+clerk_test'
/** Clerk's documented fixed verification code for test email addresses on a development instance. */
const CLERK_TEST_EMAIL_CODE = '424242'

/** What a sign-in may answer a mailed step with. */
export type SignInEmailCode =
  | { readonly kind: 'none' }
  | { readonly kind: 'vendor_test_code'; readonly code: string }
  /** The account's own secret step is the mail the app sends it: a fresh one for every sign-in, from the lab's catcher. */
  | {
      readonly kind: 'lab_mail'
      readonly secret: 'link' | 'code'
      /** A part of the link, or the words right before the code; null when the mail offers only one. */
      readonly hint: string | null
      readonly mailbox: LabMailbox
    }

/** What a persona's credential sign-in may use beyond its own origins. */
export interface PersonaSignIn {
  /** Registered lab sign-in provider origins (https): navigate and submit only, never a credential origin. */
  readonly idpOrigins: readonly string[]
  /** Those providers' declared asset origins (https): subresource loads only, never a credential origin. */
  readonly assetOrigins: readonly string[]
  /** `https://<host>` of each outside host the lab file lists: page parts only, never a credential origin. */
  readonly listedOrigins: readonly string[]
  readonly emailCode: SignInEmailCode
  /**
   * The project's faked vendor routes (`domain/lab-vendor-routes.ts`): pages the sign-in browser reaches through the
   * lab's egress gate, credentialless; never a credential origin.
   */
  readonly vendorRoutes: LabVendorRoutes
  /** The public client headers of the lab's own API gateway (`domain/lab-gateway.ts`): no visitor's credential. */
  readonly publicHeaders: readonly LabPublicHeader[]
  /** That gateway: it says which of the account's tokens go there. */
  readonly gateway: LabGateway
}

const NO_PERSONA_SIGN_IN: PersonaSignIn = Object.freeze({
  idpOrigins: Object.freeze([]),
  assetOrigins: Object.freeze([]),
  listedOrigins: Object.freeze([]),
  emailCode: Object.freeze({ kind: 'none' }),
  vendorRoutes: Object.freeze({ kind: 'none' }),
  publicHeaders: Object.freeze([]),
  gateway: Object.freeze({ kind: 'none' }),
})

/**
 * The Frontend API origin a Clerk development publishable key encodes, or null for anything else (a production key,
 * a malformed key, or a host outside Clerk's development Frontend API domain).
 */
function clerkDevFrontendOrigin(publishableKey: string): string | null {
  if (!publishableKey.startsWith(CLERK_DEV_KEY_PREFIX)) return null
  const body = publishableKey.slice(CLERK_DEV_KEY_PREFIX.length)
  // @syntactic-regex: rfc RFC 4648 §4 base64 alphabet — publishable key body codec, never a classifier
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null
  const decoded = Buffer.from(body, 'base64').toString('utf8')
  if (!decoded.endsWith('$')) return null
  const host = normalizeHostname(decoded.slice(0, -1))
  if (!host.endsWith(CLERK_DEV_FRONTEND_SUFFIX)) return null
  const instance = host.slice(0, -CLERK_DEV_FRONTEND_SUFFIX.length)
  // @syntactic-regex: rfc RFC 1123 §2.1 DNS label — the development instance name, structural host syntax only
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(instance)) return null
  return `https://${host}`
}

/**
 * Where a registered provider signs people in: its Frontend API, and the hosted page of that same development instance
 * (`<instance>.clerk.accounts.dev` has its page at `<instance>.accounts.dev`).
 */
function providerSignInOrigins({ origin }: LabSignInProvider): string[] {
  if (!origin.endsWith(CLERK_DEV_FRONTEND_SUFFIX)) return [origin]
  const instance = origin.slice(0, -CLERK_DEV_FRONTEND_SUFFIX.length)
  return [origin, `${instance}${CLERK_DEV_HOSTED_SUFFIX}`]
}

/**
 * `https://<host>` of each declared sign-in asset host: a bare, lowercase DNS name (never an IP literal, port, path or
 * the provider origin itself), else the whole registration is refused.
 */
function signInAssetOrigins(hosts: readonly string[], providerOrigin: string): string[] {
  const origins: string[] = []
  for (const raw of hosts) {
    const host = normalizeHostname(raw)
    const labels = host.split('.')
    const dnsName =
      host === raw &&
      labels.length >= 2 &&
      // @syntactic-regex: rfc RFC 1123 §2.1 DNS label per dot-separated part — structural host syntax only
      labels.every(l => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) &&
      // @syntactic-regex: rfc RFC 1123 §2.1 all-digit final label — an IPv4 literal, never a DNS name
      !/^[0-9]+$/.test(labels.at(-1) ?? '')
    const origin = `https://${host}`
    if (!dnsName || origin === providerOrigin) {
      throw new Error(
        `Sign-in asset host "${raw}" is not a bare DNS host name (vendor.assetHosts in the vendor's service file).`,
      )
    }
    if (!origins.includes(origin)) origins.push(origin)
  }
  return origins
}

/** `kovo lab boot`: register (or replace) the lab's sign-in provider for one vendor of a local-lab project. */
export function registerLabSignInProvider(
  storage: Store,
  input: z.output<typeof registerLabSignInProviderSchema>,
): { id: string; origin: string } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (!isLabProject(project)) {
      throw new Error(
        'Only a local-lab project (the project kovo lab boot registers) has lab sign-in providers.',
      )
    }
    const origin = clerkDevFrontendOrigin(input.publishableKey)
    if (origin === null) {
      throw new Error(
        'The publishable key is not a Clerk development key (pk_test_...) for a Clerk development Frontend API ' +
          `(*${CLERK_DEV_FRONTEND_SUFFIX}).`,
      )
    }
    const others = storage.boundaryRows
      .projectLabSignInProviders(project.id)
      .filter(p => p.vendor !== input.vendor)
    const assetOrigins = signInAssetOrigins(input.assetHosts, origin)
    const provider: LabSignInProvider = {
      vendor: input.vendor,
      origin,
      devApp: input.devApp,
      assetOrigins,
    }
    storage.boundaryRows.setProjectLabSignInProviders(project.id, [...others, provider])
    storage.event(
      null,
      'project.lab_sign_in_provider_registered',
      'Lab sign-in provider registered.',
      {
        projectId: project.id,
        vendor: input.vendor,
        devApp: input.devApp,
      },
    )
    return { id: project.id, origin }
  })
}

/**
 * The `loginConfig.idpOrigins` a credential-login persona stores: each requested origin must be a provider the
 * project's lab registered (a hand-typed identity-provider origin is refused); none requested means every registered
 * provider, so a persona registered from outside the lab's repo still signs in through its lab's provider.
 */
function admitPersonaSignInOrigins(
  storage: Store,
  projectId: string,
  requested: readonly string[] | undefined,
): string[] {
  const registered = storage.boundaryRows.projectLabSignInProviders(projectId).map(p => p.origin)
  if (requested === undefined) return registered
  const admitted: string[] = []
  for (const raw of requested) {
    const origin = normalizeScopeOrigin(raw)
    if (origin === null || !registered.includes(origin)) {
      const known =
        registered.length > 0 ? `its lab's provider is ${registered.join(', ')}` : 'it has none'
      throw new Error(
        `Sign-in provider "${raw}" is not one Kovo registered for this project (${known}). A sign-in provider comes ` +
          "only from the lab's vendor state: kovo lab boot registers it for a lab running Clerk in test mode.",
      )
    }
    if (!admitted.includes(origin)) admitted.push(origin)
  }
  return admitted
}

/**
 * A credential-login config with its admitted sign-in providers (the key is dropped when there are none). An account that
 * signs in by mail is admitted only in a local lab: nothing else has a mail catcher.
 */
export function withAdmittedSignInOrigins<
  Config extends Pick<PersonaLoginConfig, 'idpOrigins' | 'signInVia'>,
>(
  storage: Store,
  projectId: string,
  config: Config,
  requested: readonly string[] | undefined,
): Config {
  if (isMailSignIn(config.signInVia) && !isLabProject(storage.project(projectId)))
    throw new Error(
      'Only an account of a lab Kovo booted can sign in by a mailed link or code: Kovo reads that mail from the ' +
        "lab's own catcher, never from a real mailbox.",
    )
  const { idpOrigins: _requested, ...rest } = config
  const admitted = admitPersonaSignInOrigins(storage, projectId, requested)
  return (admitted.length > 0 ? { ...rest, idpOrigins: admitted } : rest) as Config
}

const isClerkTestAddress = (email: string): boolean => {
  const at = email.lastIndexOf('@')
  return at > 0 && email.slice(0, at).toLowerCase().endsWith(CLERK_TEST_EMAIL_TAG)
}

/**
 * The persona's sign-in providers that the project's lab still registers (a stale one is dropped, never widened), and
 * Clerk's fixed development email code only for a `+clerk_test` address on a registered Clerk provider, whoever owns the
 * development app: registration admits only development instances, and Clerk sends no email to such an address.
 */
export function personaSignIn(
  storage: Store,
  projectId: string,
  config: PersonaLoginConfig,
  email: string,
): PersonaSignIn {
  if (!isLabProject(storage.project(projectId))) return NO_PERSONA_SIGN_IN
  const wanted = new Set(config.idpOrigins ?? [])
  const providers = storage.boundaryRows
    .projectLabSignInProviders(projectId)
    .filter(p => wanted.has(p.origin))
  const gateway = projectLabGateway(storage, projectId)
  const testCode = isClerkTestAddress(email) && providers.some(p => p.vendor === 'clerk')
  return {
    idpOrigins: providers.flatMap(providerSignInOrigins),
    assetOrigins: [...new Set(providers.flatMap(p => p.assetOrigins))],
    listedOrigins: storage.boundaryRows.projectLabListedHosts(projectId).map(h => `https://${h}`),
    emailCode: isMailSignIn(config.signInVia)
      ? {
          ...{ kind: 'lab_mail', secret: config.signInVia === 'mail-link' ? 'link' : 'code' },
          hint: config.mailHint ?? null,
          mailbox: labMailboxPort()({ dataDir: storage.directory, projectId }),
        }
      : testCode
        ? { kind: 'vendor_test_code', code: CLERK_TEST_EMAIL_CODE }
        : { kind: 'none' },
    vendorRoutes: projectLabVendorRoutes(storage, projectId),
    publicHeaders: labPublicHeadersOf(gateway),
    gateway,
  }
}
