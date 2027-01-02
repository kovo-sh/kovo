/**
 * How an answer handed its caller a credential, as `responseCredentialIssuance` reads it. Types only, so a ledger row may
 * name it without its reader.
 */
export type CredentialIssuance = 'cookie' | 'non_cookie' | 'both' | 'none'
/** What a record keeps: an answer that issued nothing leaves the field out. */
export type RecordedCredentialIssuance = Exclude<CredentialIssuance, 'none'>
