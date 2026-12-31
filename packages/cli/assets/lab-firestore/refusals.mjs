// How the lab's Firestore says no. The words are those of the real service, as recorded in `tests/fixtures/firestore-expected.json`.
// Where Google's words were not recorded, the comment says so.

/** Google's number of each code this server speaks of, as channels and gRPC say it (`google.rpc.Code`), and its HTTP status. */
const NUMBERS = /** @type {const} */ ({
  INVALID_ARGUMENT: [3, 400], NOT_FOUND: [5, 404], ALREADY_EXISTS: [6, 409], PERMISSION_DENIED: [7, 403], FAILED_PRECONDITION: [9, 400],
  ABORTED: [10, 409], UNIMPLEMENTED: [12, 501], INTERNAL: [13, 500], UNAUTHENTICATED: [16, 401],
})
/** The code and the HTTP status of a number, or null: this server does not speak of it. @param {number} number */
export function codeOfNumber(number) {
  const found = Object.entries(NUMBERS).find(([, [its]]) => its === number)
  return found === undefined ? null : { code: found[0], status: found[1][1] }
}

/** A refusal: thrown wherever a request is judged, sent by the server. */
export class Refusal extends Error {
  /** @param {number} status @param {string} code Google's name of the status @param {string} message */
  constructor(status, code, message) {
    super(message)
    this.status = status
    this.code = code
  }

  /** The refusal as channels and gRPC say it. */
  cause() {
    return { code: NUMBERS[this.code][0], message: this.message }
  }

  body() {
    return { error: { code: this.status, message: this.message, status: this.code } }
  }
}

export const notAllowed = () => new Refusal(403, 'PERMISSION_DENIED', 'Missing or insufficient permissions.')
export const wrongCredential = () =>
  new Refusal(
    401,
    'UNAUTHENTICATED',
    'Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication ' +
      'credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.',
  )
export const tokenRanOut = () => new Refusal(401, 'UNAUTHENTICATED', 'Missing or invalid authentication.')
export const scopeMissing = () => new Refusal(403, 'PERMISSION_DENIED', 'Request had insufficient authentication scopes.')
export const otherProject = () => new Refusal(403, 'PERMISSION_DENIED', 'Permission denied on the service.')
/** @param {string} database @param {string} project */
export const noDatabase = (database, project) =>
  new Refusal(
    404,
    'NOT_FOUND',
    `The database ${database} does not exist for project ${project} Please visit ` +
      `https://console.cloud.google.com/datastore/setup?project=${project} to add a Cloud Datastore or Cloud Firestore database.`,
  )

/** @param {string} message */
export const invalid = message => new Refusal(400, 'INVALID_ARGUMENT', message)
/** @param {string} why */
export const badPayload = why => invalid(`Invalid JSON payload received. ${why}`)
/** @param {string} id */
export const collectionIsPath = id => invalid(`Collection id "${id}" is invalid because it contains "/".`)
/** @param {string} at the field, in Google's words */
export const mustNotBeSet = at => invalid(`${at} must not be set`)
/** @param {string} database @param {string} asked the full names of the two */
export const otherDatabase = (database, asked) =>
  invalid(`The request was for database '${database}' but was attempting to access database '${asked}'`)
/** One target of a channel that leads elsewhere. */
export const targetElsewhere = () => invalid('Cannot add a target for a different database.')
export const cursorElsewhere = () => invalid('The cursor key is in a different database than the query')
/** The real service quotes the text around the number after this. */
export const beyondDouble = () => badPayload('Number exceeds the range of double.')
/** Not recorded: Google's general words, for a request whose own were not. */
export const badRequest = () => invalid('Request contains an invalid argument.')
/** Kovo's words, never Google's: the real service has this and the lab does not. @param {string} what */
export const notInLab = what => new Refusal(501, 'UNIMPLEMENTED', `${what} is not supported in a Kovo lab.`)

/**
 * The largest request that Google takes, and no limit of Kovo's: "Maximum API request size: 18 MiB", under "Writes and transactions" of
 * https://firebase.google.com/docs/firestore/quotas (as of 2026-12-18).
 */
export const REQUEST_BYTES = 18 * 1024 * 1024
/** Not recorded: the words that apps report from the real service. */
export const tooLarge = () => invalid(`Request payload size exceeds the limit: ${REQUEST_BYTES} bytes.`)
/** Where the body of a plain call, or of a request of a channel, ends. */
export const REQUEST_END = Object.freeze({ most: REQUEST_BYTES, onMore: tooLarge })

/** @param {string} name */
export const noDocument = name => new Refusal(404, 'NOT_FOUND', `Document "${name}" not found.`)
/** @param {string} name */
export const nothingToUpdate = name => new Refusal(404, 'NOT_FOUND', `No document to update: ${name}`)
/** @param {string} name */
export const alreadyExists = name => new Refusal(409, 'ALREADY_EXISTS', `Document already exists: ${name}`)
export const otherVersion = () =>
  new Refusal(400, 'FAILED_PRECONDITION', 'the stored version does not match the required base version')
export const transactionOver = () =>
  new Refusal(409, 'ABORTED', 'The referenced transaction has expired or is no longer valid.')
/** Not recorded, as the words changed from run to run: a transaction that lost against another one. Libraries go by the code. */
export const contention = () =>
  new Refusal(409, 'ABORTED', 'Too much contention on these documents. Please try again.')
/** Google's general words for a fault of its own; the log of this service says more. */
export const fault = () => new Refusal(500, 'INTERNAL', 'Internal error encountered.')
