/**
 * Static registry of known MCP clients allowed to talk to outlook-mcp-hardened.
 *
 * Per ADR-0003 (Niveau B), we intentionally do NOT support open dynamic client
 * registration. Each entry below maps a client identity to its exact-match
 * redirect_uri allowlist. New entries require a PR + cross-review (ADR-0001).
 *
 * Why exact-match strings instead of regex / wildcard:
 *   Codex review B1 (BLOCKER conf 96) — wildcard `https://claude.ai/*` is a
 *   code-exfiltration vector. The fixed-callback assumption that justifies
 *   Claude.ai as a trusted public client is destroyed the moment any sub-route
 *   becomes a legitimate destination.
 *
 * Sources of truth for the URIs below:
 *   - Anthropic public docs / tested integration with claude.ai
 *   - Bug Anthropic claude-ai-mcp#82 workaround (endpoints at root path)
 *   - ChatGPT : https://developers.openai.com/plugins/build/auth (read
 *     2026-12-12) — see `parseChatGptRedirectUris()` and docs/CHATGPT.md.
 */

import { normalizeRedirectUri } from './redirect-uri.js';

export interface RegisteredClient {
  readonly clientName: string;
  readonly redirectUris: ReadonlySet<string>;
  /** Scopes the client is allowed to request (intersected at /authorize). */
  readonly allowedScopes: ReadonlySet<string>;
}

const CLAUDE_AI_REDIRECT_URIS: ReadonlySet<string> = new Set([
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
]);

const CLAUDE_AI_ALLOWED_SCOPES: ReadonlySet<string> = new Set([
  // Microsoft Graph scopes we expose. The actual intersection at /authorize
  // also passes through writePolicy (read-only by default, write opt-in via
  // --enable-send / --enable-write).
  'User.Read',
  'Mail.Read',
  'Mail.ReadWrite', // required by --enable-send write tools (create-draft, update-mail, etc.)
  'Mail.Send',
  'Calendars.Read',
  'Calendars.ReadWrite',
  'offline_access',
  'openid',
  'profile',
]);

/**
 * OIDC + refresh meta-scopes that MUST be forwarded to AAD when requested,
 * even if they are not in the writePolicy-derived "known Graph scopes" set
 * (because they are NOT Graph permissions — they are protocol-level scopes
 * baked into every AAD token request).
 *
 * Cf. N0 cross-review BLOCKER B1 (offline_access dropped → refresh token
 * absent → session dies after 1h) and IMPORTANT I2 (User.Read dropped →
 * /me 403 → "logged out" UX). These scopes are gated only by the per-client
 * allowlist (CLAUDE_AI_ALLOWED_SCOPES), not by the endpoint-derived KNOWN
 * set used for fine-grained Graph permissions.
 */
export const META_SCOPES: ReadonlySet<string> = new Set([
  'offline_access',
  'openid',
  'profile',
  'User.Read',
]);

const REGISTERED_CLIENTS: ReadonlyMap<string, RegisteredClient> = new Map([
  [
    'claude',
    {
      clientName: 'claude',
      redirectUris: CLAUDE_AI_REDIRECT_URIS,
      allowedScopes: CLAUDE_AI_ALLOWED_SCOPES,
    },
  ],
]);

/**
 * ChatGPT (OpenAI "Add custom MCP server") — admitted client, OFF by default.
 *
 * ChatGPT's OAuth callback is per connector : `https://chatgpt.com/connector/
 * oauth/{callback_id}`. The stable `https://chatgpt.com/connector_platform_
 * oauth_redirect` is only used when the authorization server satisfies RFC
 * 9207 issuer identification, which a proxy to AAD cannot (AAD answers the
 * callback directly, without our `iss`). The callback_id is only known once
 * the connector exists in ChatGPT, so the exact URIs come from the operator :
 *
 *   OUTLOOK_MCP_CHATGPT_REDIRECT_URIS=<uri>[,<uri>...]
 *
 * Each entry is still an EXACT-MATCH allowlist value (codex B1 : no wildcard).
 * The shape check below only bounds what the operator may admit under the
 * `chatgpt` name : a typo or a foreign host fails the boot instead of silently
 * opening the allowlist to an arbitrary redirect target.
 *
 * Why not CIMD (`https://chatgpt.com/oauth/client.json`) : resolving a Client
 * ID Metadata Document means fetching chatgpt.com, which the hardcoded egress
 * allowlist forbids (CLAUDE.md principle 3). ChatGPT falls back to DCR, which
 * our /register serves only for allowlisted redirect_uris.
 */
export const CHATGPT_REDIRECT_URIS_ENV = 'OUTLOOK_MCP_CHATGPT_REDIRECT_URIS';

// The stable `connector_platform_oauth_redirect` is REFUSED : shared by every
// ChatGPT connector of every account, it would admit any ChatGPT user, and it
// is meant for RFC 9207 servers only (contradictoire 2026-12-12, P1-1).
// callback_id : RFC 3986 unreserved characters only, 1..128. Normalized input
// (lowercased host, query/fragment preserved) must match the whole string.
const CHATGPT_CALLBACK_REDIRECT_URI = /^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9._~-]{1,128}$/;

/**
 * Parse the operator-supplied ChatGPT redirect URIs. Empty / unset → empty set
 * (ChatGPT not admitted). Any entry that is not a ChatGPT callback → throws, so
 * a misconfiguration stops the boot rather than widening the allowlist.
 */
export function parseChatGptRedirectUris(raw: string | undefined): ReadonlySet<string> {
  const uris = new Set<string>();
  if (!raw) return uris;
  for (const [index, entry] of raw.split(',').entries()) {
    const trimmed = entry.trim();
    if (trimmed === '') continue;
    const normalized = normalizeRedirectUri(trimmed);
    const isChatGpt = normalized !== null && CHATGPT_CALLBACK_REDIRECT_URI.test(normalized);
    if (!isChatGpt) {
      throw new Error(
        `${CHATGPT_REDIRECT_URIS_ENV}: entry #${index + 1} is not a ChatGPT per-connector OAuth ` +
          `callback (expected https://chatgpt.com/connector/oauth/<callback_id>, exact, ` +
          `no query/fragment). See docs/CHATGPT.md.`
      );
    }
    uris.add(normalized);
  }
  return uris;
}

type Env = Readonly<Record<string, string | undefined>>;

function registeredClients(env: Env): ReadonlyMap<string, RegisteredClient> {
  const chatgptUris = parseChatGptRedirectUris(env.OUTLOOK_MCP_CHATGPT_REDIRECT_URIS);
  if (chatgptUris.size === 0) return REGISTERED_CLIENTS;
  const clients = new Map(REGISTERED_CLIENTS);
  clients.set('chatgpt', {
    clientName: 'chatgpt',
    redirectUris: chatgptUris,
    // Same Outlook scope set as Claude.ai ; writePolicy still narrows it.
    allowedScopes: CLAUDE_AI_ALLOWED_SCOPES,
  });
  return clients;
}

/**
 * Returns the union of all registered redirect URIs across all known clients.
 * Used as the allowlist passed to `validateRedirectUri()` when we don't (yet)
 * know which client is making the call — for instance at /authorize before we
 * have parsed `client_id`. Caller is responsible for any per-client narrowing.
 * Throws when OUTLOOK_MCP_CHATGPT_REDIRECT_URIS is malformed (boot-time guard :
 * http-app.ts calls this once while building the app).
 */
export function allRegisteredRedirectUris(env: Env = process.env): ReadonlySet<string> {
  const all = new Set<string>();
  for (const client of registeredClients(env).values()) {
    for (const uri of client.redirectUris) all.add(uri);
  }
  return all;
}

/**
 * Returns the union of all scopes any registered client is allowed to request.
 * The effective per-request scope is further narrowed by writePolicy + RFC 6749
 * §3.3 intersection (cf. `intersectScopes()`).
 */
export function allRegisteredScopes(env: Env = process.env): ReadonlySet<string> {
  const all = new Set<string>();
  for (const client of registeredClients(env).values()) {
    for (const scope of client.allowedScopes) all.add(scope);
  }
  return all;
}

export function getRegisteredClient(
  clientName: string,
  env: Env = process.env
): RegisteredClient | undefined {
  return registeredClients(env).get(clientName);
}
