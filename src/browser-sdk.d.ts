import type {
  NormalizedVeilBreakMode,
  VeilBreakAttestation,
  VeilBreakHandshakeProof,
  VeilBreakInteraction,
  VeilBreakMode,
} from "./probes.js";

export interface BuildBrowserGateOptions {
  basePath?: string;
  defaultMode?: VeilBreakMode;
  /**
   * Same-origin paths automatically protected by standalone `gate.js` builds (`unified` omitted or `false`)
   * via instrumented `fetch()` and async `XMLHttpRequest`. When a nonempty `protectedRules` list is also
   * supplied, `protectedRules` takes precedence over `protectedPaths` for standalone route protection.
   * When `unified: true`, `buildBrowserGateScript()` omits Fetch/XHR hooks and request handling is supplied
   * by the unified integration (for example, ProxySnare).
   * Note (standalone instrumentation): Attested protected async XHR requests are always dispatched via
   * `fetch(..., { mode: "same-origin" })` to prevent cross-origin redirect credential leaks (unattested
   * monitor-mode fallbacks after ticket failure use `mode: "cors"`). Eligible attested `GET`/`HEAD`
   * requests include `X-VB-Handoff: 1` so cross-origin redirects can complete credential-free via
   * `200` + `X-VB-Handoff-URL` without forwarding `X-VB-*` headers. Because all attested protected async
   * XHR traffic uses Fetch (which cannot observe upload completion separately from response arrival),
   * response headers uniformly trigger `xhr.upload` completion (`window.VeilBreak.xhrUploadSemantics === "response-coupled"`),
   * while `xhr.timeout` may still fire before any response headers arrive. Under strict Trusted Types
   * without a `defaultPolicy`, body-bearing HTML or internal-DTD XML document responses that fail
   * `DOMParser` fall back to local credential-free `blob:` `XMLHttpRequest` parsing (never sending
   * `X-VB-*` headers on native XHR; requires `blob:` in `connect-src` or a vetting `defaultPolicy`
   * or route exemption, and fails closed with `error` + `loadend` if `blob:` is blocked by CSP).
   * Locally parsed XML `responseXML` documents expose the final response URL on `doc.URL`,
   * `doc.documentURI`, and `doc.baseURI`, while descendant XML child nodes retain the local
   * parser's internal document URL.
   */
  protectedPaths?: Array<string | RegExp | { regex: string; flags?: string }>;
  /**
   * Explicit route rules for standalone `gate.js` builds. When nonempty, takes precedence over `protectedPaths`.
   */
  protectedRules?: Array<string | RegExp | { regex: string; flags?: string }> | null;
  autoBlockPage?: boolean;
  antiCdp?: boolean;
  allowDevTools?: boolean;
  unified?: boolean;
  embedded?: boolean;
  stealthMode?: boolean;
  blockSoftwareWebgl?: boolean;
  attestSecret?: Buffer | string;
  _shareBaseRealm?: boolean;
  includeTicketPow?: boolean;
  sri?: boolean;
  policyLocked?: boolean;
  userGestureWindowMs?: number;
  allowBlockPageOverridePath?: string;
}

export interface BuildPlaygroundOptions {
  basePath?: string;
  mode?: VeilBreakMode;
  antiCdp?: boolean;
  allowDevTools?: boolean;
}

export interface VeilBreakInteractionSnapshot extends VeilBreakInteraction {
  ts: number;
  passive: boolean;
  consecutiveTeleports: number;
}

export interface VeilBreakClickEvaluation {
  ok: boolean;
  blocked: boolean;
  score: number;
  threshold: number;
  mode: NormalizedVeilBreakMode;
  reasons: string[];
  details: VeilBreakInteractionSnapshot | null;
}

export interface VeilBreakBrowserVerifyOptions {
  mode?: VeilBreakMode;
  ticket?: string;
  nonce?: string;
  challenge?: string;
  difficulty?: number;
  method?: string;
  path?: string;
  antiCdp?: boolean;
  allowDevTools?: boolean;
  includeInteraction?: boolean;
  interactionSnap?: VeilBreakInteractionSnapshot | null;
  callTs?: number | null;
}

export interface VeilBreakBrowserVerifyResult {
  ok: boolean;
  blocked: boolean;
  mode: NormalizedVeilBreakMode;
  threshold: number;
  score: number;
  flags: number;
  reasons: string[];
  details: Record<string, unknown>;
  interaction: VeilBreakClickEvaluation | null;
  attest: VeilBreakAttestation | null;
}

export interface VeilBreakCdpStatus {
  readonly active: boolean;
  readonly runtimeEnable: boolean;
  readonly automationGlobals: boolean;
  readonly runtimeInjection: boolean;
  readonly webdriver: boolean;
  readonly consoleTampered: boolean;
}

export interface VeilBreakBrowserApi {
  readonly verify: (options?: VeilBreakBrowserVerifyOptions) => Promise<VeilBreakBrowserVerifyResult>;
  readonly collectHandshakeProof: (challenge?: string) => Promise<VeilBreakHandshakeProof | null>;
  readonly detectCdpActive: (
    opts?: boolean | { skipCache?: boolean; allowFullScan?: boolean }
  ) => VeilBreakCdpStatus;
  readonly evaluateClick: (
    event?: unknown,
    targetEl?: object | null,
    mode?: VeilBreakMode
  ) => VeilBreakClickEvaluation;
  readonly getLastInteraction: () => Readonly<VeilBreakInteractionSnapshot> | null;
  readonly version: string;
  readonly mode: NormalizedVeilBreakMode;
  readonly unified: boolean;
  readonly antiCdp: boolean;
  readonly xhrUploadSemantics: "response-coupled";
}

export function buildBrowserGateScript(options?: BuildBrowserGateOptions): string;
export function buildPlaygroundHtml(options?: BuildPlaygroundOptions): string;
