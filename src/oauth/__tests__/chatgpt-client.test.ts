/**
 * ChatGPT as an admitted OAuth client (docs/CHATGPT.md) — registry level.
 * HTTP-level behavior : test/e2e/chatgpt-client.test.ts.
 *
 * Contract :
 *   - OFF by default : without OUTLOOK_MCP_CHATGPT_REDIRECT_URIS, ChatGPT's
 *     callback is rejected at /register and /authorize (ADR-0003 : registered
 *     clients only).
 *   - ON : only the exact operator-listed ChatGPT callbacks are admitted.
 *   - A non-ChatGPT value in the env var fails the boot (never widens the
 *     allowlist).
 *   - No CIMD advertised (egress allowlist forbids fetching chatgpt.com) and
 *     no RFC 9207 `iss` claim (AAD answers the callback, not us).
 */
import { describe, expect, it } from "vitest";
import {
  CHATGPT_REDIRECT_URIS_ENV,
  allRegisteredRedirectUris,
  getRegisteredClient,
  parseChatGptRedirectUris,
} from "../registered-clients.js";
import { validateRedirectUri } from "../redirect-uri.js";

const CALLBACK = "https://chatgpt.com/connector/oauth/AbC-123_x";
const STABLE = "https://chatgpt.com/connector_platform_oauth_redirect";

describe("parseChatGptRedirectUris", () => {
  it("returns an empty set when unset or blank (ChatGPT not admitted)", () => {
    expect(parseChatGptRedirectUris(undefined).size).toBe(0);
    expect(parseChatGptRedirectUris("").size).toBe(0);
    expect(parseChatGptRedirectUris(" , ").size).toBe(0);
  });

  it("accepts the per-connector callback, exact", () => {
    const uris = parseChatGptRedirectUris(` ${CALLBACK} , `);
    expect([...uris]).toEqual([CALLBACK]);
  });

  it("refuses the stable callback shared by every ChatGPT connector", () => {
    expect(() => parseChatGptRedirectUris(`${CALLBACK},${STABLE}`)).toThrow(/entry #2/);
  });

  it("normalizes the host case like the /authorize validator", () => {
    const uris = parseChatGptRedirectUris(
      "https://ChatGPT.com/connector/oauth/AbC-123_x",
    );
    expect(uris.has(CALLBACK)).toBe(true);
  });

  it.each([
    ["foreign host", "https://attacker.example/connector/oauth/abc"],
    ["subdomain", "https://evil.chatgpt.com/connector/oauth/abc"],
    ["look-alike host", "https://chatgpt.com.evil.example/connector/oauth/abc"],
    ["http scheme", "http://chatgpt.com/connector/oauth/abc"],
    ["non-default port", "https://chatgpt.com:8443/connector/oauth/abc"],
    ["userinfo", "https://x@chatgpt.com/connector/oauth/abc"],
    ["wildcard", "https://chatgpt.com/connector/oauth/*"],
    ["empty callback id", "https://chatgpt.com/connector/oauth/"],
    ["extra path segment", "https://chatgpt.com/connector/oauth/abc/def"],
    [
      "query string",
      "https://chatgpt.com/connector/oauth/abc?next=https://evil",
    ],
    ["fragment", "https://chatgpt.com/connector/oauth/abc#x"],
    ["encoded dot", "https://chatgpt.com/connector/oauth/%2E%2E"],
    ["other chatgpt path", "https://chatgpt.com/api/callback"],
    ["claude callback smuggled", "https://claude.ai/api/mcp/auth_callback"],
    [
      "too long callback id",
      `https://chatgpt.com/connector/oauth/${"a".repeat(129)}`,
    ],
  ])("throws on %s", (_label, value) => {
    expect(() => parseChatGptRedirectUris(value)).toThrow(
      CHATGPT_REDIRECT_URIS_ENV,
    );
  });

  it("throws if ANY entry is invalid, even after valid ones", () => {
    expect(() =>
      parseChatGptRedirectUris(`${CALLBACK},https://attacker.example/cb`),
    ).toThrow(/entry #2/);
  });

  it("does not echo the rejected value in the error", () => {
    expect(() =>
      parseChatGptRedirectUris("https://attacker.example/secret-path"),
    ).toThrow(
      expect.objectContaining({
        message: expect.not.stringContaining("secret-path"),
      }),
    );
  });
});

describe("registry with ChatGPT", () => {
  it("has no chatgpt client by default", () => {
    expect(getRegisteredClient("chatgpt", {})).toBeUndefined();
    expect(validateRedirectUri(CALLBACK, allRegisteredRedirectUris({}))).toBe(
      false,
    );
  });

  it("admits exactly the configured callback when the env var is set", () => {
    const env = { [CHATGPT_REDIRECT_URIS_ENV]: CALLBACK };
    const chatgpt = getRegisteredClient("chatgpt", env);
    expect(chatgpt?.redirectUris).toEqual(new Set([CALLBACK]));
    expect(chatgpt?.allowedScopes.has("Mail.Read")).toBe(true);
    expect(chatgpt?.allowedScopes.has("Files.Read")).toBe(false);

    const allowlist = allRegisteredRedirectUris(env);
    expect(validateRedirectUri(CALLBACK, allowlist)).toBe(true);
    // Claude.ai stays admitted, other ChatGPT connectors do not.
    expect(
      validateRedirectUri("https://claude.ai/api/mcp/auth_callback", allowlist),
    ).toBe(true);
    expect(
      validateRedirectUri(
        "https://chatgpt.com/connector/oauth/other",
        allowlist,
      ),
    ).toBe(false);
    expect(validateRedirectUri(STABLE, allowlist)).toBe(false);
  });
});
