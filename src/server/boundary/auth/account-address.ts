/**
 * The one form in which Kovo compares the address (or name) of an account with another text: a mail reaches the same account
 * in any case, and an app may repeat or send the address in lower case. Never for a password or a code.
 */
export const comparableAddress = (address: string): string => address.trim().toLowerCase()
