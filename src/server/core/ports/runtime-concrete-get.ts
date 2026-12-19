/**
 * One vault-attested concrete GET the run's broker actually sent and the host captured losslessly (Plane-1
 * `CapturedWireFrame`, path untruncated, with >= 1 recorded 2xx read: a URL only ever answered 3xx is an
 * act-and-redirect GET, never replayed): the concrete path + query with the real ids the target served, never an
 * LLM-written string. `origin` scopes it (multi-origin runs never send one origin's URL at another); `pathTemplate` is
 * its normalized operation identity (dedupe + kernel `opId`).
 */
export interface RuntimeConcreteGet {
  readonly method: 'GET'
  readonly origin: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
}
