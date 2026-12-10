/**
 * GitHub connector auth round-trips (device flow + user-token refresh). Each request to GitHub's
 * OAuth endpoints aborts after `requestTimeoutMs` and fails closed with a sign-in-again error;
 * redacted upstream error detail is clipped to `maxErrorDetailChars` for operator display only.
 * A stored user token is refreshed once it is within `refreshLeewayMs` of expiry.
 */
export const GITHUB_AUTH_BUDGET = Object.freeze({
  requestTimeoutMs: 20_000,
  maxErrorDetailChars: 240,
  refreshLeewayMs: 5 * 60 * 1000,
})
