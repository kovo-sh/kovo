/** RPC handlers for project personas: vault CRUD and live sign-in verification (`src/actions.ts`). */
import {
  createProjectPersona,
  deleteProjectPersona,
  updateProjectPersona,
} from '../../boundary/custody/vault.ts'
import { registerLabGateway as registerGateway } from '../../boundary/custody/lab-gateway.ts'
import { registerLabSignInProvider as registerProvider } from '../../boundary/custody/lab-sign-in-providers.ts'
import { registerLabVendorRoutes as registerRoutes } from '../../boundary/custody/lab-vendor-routes.ts'
import { recordPersonaEntitlement as recordEntitlement } from '../../boundary/custody/persona-entitlement.ts'
import { forgetLabSessions as forgetSessions } from '../../boundary/custody/persona-sign-in-check.ts'
import { payPersonaCheckout as payCheckout } from '../../boundary/auth/persona-checkout.ts'
import { personaCheckProgress, testPersonaAuth } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'

function registerPersona({ store }: ActionContext, data: Parameters<typeof createProjectPersona>[1]) {
  return createProjectPersona(store(), data)
}

function updatePersona({ store }: ActionContext, data: Parameters<typeof updateProjectPersona>[1]) {
  return updateProjectPersona(store(), data)
}

function removePersona({ store }: ActionContext, data: Parameters<typeof deleteProjectPersona>[1]) {
  return deleteProjectPersona(store(), data)
}

function registerLabSignInProvider({ store }: ActionContext, data: Parameters<typeof registerProvider>[1]) {
  return registerProvider(store(), data)
}

function registerLabVendorRoutes({ store }: ActionContext, data: Parameters<typeof registerRoutes>[1]) {
  return registerRoutes(store(), data)
}

function registerLabGateway({ store }: ActionContext, data: Parameters<typeof registerGateway>[1]) {
  return registerGateway(store(), data)
}

function forgetLabSessions({ store }: ActionContext, data: Parameters<typeof forgetSessions>[1]) {
  return forgetSessions(store(), data)
}

function checkPersonaAuth({ store, execution }: ActionContext, data: Parameters<typeof testPersonaAuth>[2]) {
  return testPersonaAuth(store(), execution().broker, data, execution().personaAuth)
}

/** How far a check under way is: for whoever waits for `checkPersonaAuth`, which answers only at its end. */
function checkPersonaProgress(_ctx: ActionContext, { personaId }: { personaId: string }) {
  return personaCheckProgress(personaId)
}

function recordPersonaEntitlement({ store }: ActionContext, data: Parameters<typeof recordEntitlement>[1]) {
  return recordEntitlement(store(), data)
}

function payPersonaCheckout({ store, execution }: ActionContext, data: Parameters<typeof payCheckout>[2]) {
  return payCheckout(store(), execution().personaAuth, data)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const personasRpc = Object.freeze({
  registerPersona,
  updatePersona,
  removePersona,
  registerLabSignInProvider,
  registerLabVendorRoutes,
  registerLabGateway,
  forgetLabSessions,
  checkPersonaAuth,
  checkPersonaProgress,
  recordPersonaEntitlement,
  payPersonaCheckout,
})
