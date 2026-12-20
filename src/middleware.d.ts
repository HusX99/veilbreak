import type * as http from "node:http";
import type { NormalizedVeilBreakMode, VeilBreakMode, VeilBreakPreset, VeilBreakHandshakeProof, VeilBreakVerdict } from "./probes.js";
import type { HardnessLevel, TrialRateLimiter, TrialRateLimiterOptions } from "./rate-limit.js";

export interface VeilBreakRequest extends http.IncomingMessage {
  originalUrl?: string;
  ip?: string;
  veilBreak?: VeilBreakVerdict;
}

export interface VeilBreakMiddlewareOptions {
  mode?: VeilBreakMode;
  basePath?: string;
  protectedPaths?: Array<string | RegExp>;
  ticketTtlMs?: number;
  maxTickets?: number;
  maxTicketsPerMinPerIp?: number;
  storeTimeoutMs?: number;
  ticketPowBits?: number;
  bindIp?: boolean;
  requireFetchMetadata?: boolean;
  blockAiCrawlers?: boolean;
  antiCdp?: boolean;
  allowDevTools?: boolean;
  autoBlockPage?: boolean;
  sri?: boolean;
  unified?: boolean;
  stealthMode?: boolean;
  blockSoftwareWebgl?: boolean;
  silentReject?: boolean;
  hardness?: HardnessLevel | string;
  attestSecret?: Buffer | string;
  trialRateLimit?: boolean | TrialRateLimiterOptions;
  rateLimiter?: TrialRateLimiter | null;
  includeTicketPow?: boolean;
  userGestureWindowMs?: number;
  enablePlayground?: boolean;
  exposeDebugHeaders?: boolean;
  trustProxy?: string | string[] | null;
  store?: (
    {
      get(key: string): unknown | Promise<unknown>;
      set(key: string, value: unknown, ttlMs?: number): unknown | Promise<unknown>;
    } & (
      | { take(key: string): unknown | Promise<unknown>; delete?(key: string): unknown | Promise<unknown>; del?(key: string): unknown | Promise<unknown> }
      | { delete(key: string): unknown | Promise<unknown>; take?(key: string): unknown | Promise<unknown>; del?(key: string): unknown | Promise<unknown> }
      | { del(key: string): unknown | Promise<unknown>; take?(key: string): unknown | Promise<unknown>; delete?(key: string): unknown | Promise<unknown> }
    )
  ) | null;
  onDetect?: ((event: VeilBreakVerdict & { path: string; method: string }) => void) | null;
}

export interface VeilBreakServerOptions extends VeilBreakMiddlewareOptions {
  target?: string;
  injectGate?: boolean;
  sriOnPublicCache?: boolean;
  maxHtmlBytes?: number;
  upstreamTimeoutMs?: number;
  upstreamSignKey?: Buffer | Uint8Array | string | null;
}

export interface VeilBreakMiddleware {
  (req: VeilBreakRequest, res: http.ServerResponse, next?: (err?: unknown) => void): Promise<boolean>;
  mode: NormalizedVeilBreakMode;
  basePath: string;
  rateLimiter: TrialRateLimiter | null;
  gateSri: string;
  gateVersion: string;
  gateJs: string;
  preset: VeilBreakPreset;
  verifyHandshakeProof(opts?: {
    mode?: VeilBreakMode;
    headers?: Record<string, string | string[] | undefined>;
    proof?: VeilBreakHandshakeProof | unknown;
    expectedChallenge?: string;
    requireFetchMetadata?: boolean;
    blockAiCrawlers?: boolean;
    antiCdp?: boolean;
    allowDevTools?: boolean;
    attestSecret?: Buffer | string;
    blockSoftwareWebgl?: boolean;
    skipHeaderChecks?: boolean;
  }): VeilBreakVerdict & { cdpActive: boolean };
}

export interface VeilBreakServer {
  server: http.Server;
  mode: NormalizedVeilBreakMode;
  rateLimiter: TrialRateLimiter | null;
  listen(port?: number, host?: string): Promise<string>;
  close(): Promise<void>;
}

export const UPSTREAM_VERIFIED_HEADER: "X-VeilBreak-Verified";

export interface VerifyUpstreamVerifiedOptions {
  nowSec?: number;
  maxSkewSec?: number;
}

export interface VerifyUpstreamVerifiedResult {
  ok: boolean;
  reason?: string;
  ts?: number;
}

export function signUpstreamVerifiedHeader(
  key: Buffer | Uint8Array | string,
  method?: string,
  urlPath?: string,
  nowSec?: number
): string;
export function verifyUpstreamVerifiedHeader(
  key: Buffer | Uint8Array | string,
  headerValue: string | string[] | null | undefined,
  method?: string,
  urlPath?: string,
  options?: VerifyUpstreamVerifiedOptions
): VerifyUpstreamVerifiedResult;
export function createVeilBreakMiddleware(options?: VeilBreakMiddlewareOptions): VeilBreakMiddleware;
export function createVeilBreakServer(options?: VeilBreakServerOptions): VeilBreakServer;
export function injectGateIntoHtml(
  html: string,
  basePath: string,
  mode: string,
  autoBlockPage?: boolean,
  antiCdp?: boolean,
  opts?: { sri?: string; version?: string; unified?: boolean; allowDevTools?: boolean; bridgeToken?: string }
): string;
export { normalizePathname } from "./probes.js";
