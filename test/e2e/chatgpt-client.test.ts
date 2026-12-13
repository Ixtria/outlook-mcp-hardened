/**
 * ChatGPT as an admitted OAuth client (docs/CHATGPT.md) — HTTP level, against
 * the production `createHardenedOAuthApp` wiring. Registry-level contract :
 * src/oauth/__tests__/chatgpt-client.test.ts.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CHATGPT_REDIRECT_URIS_ENV } from "../../src/oauth/registered-clients.js";
import {
  attachLogCapture,
  startFullOauthFixture,
  type FullOauthFixture,
  type LogCapture,
} from "../helpers/oauth-server-fixture.js";

const CALLBACK = "https://chatgpt.com/connector/oauth/AbC-123_x";

describe("HTTP stack with ChatGPT admitted", () => {
  let fixture: FullOauthFixture | undefined;
  let capture: LogCapture;

  beforeEach(() => {
    capture = attachLogCapture();
  });

  afterEach(async () => {
    await fixture?.close();
    fixture = undefined;
    capture.restore();
    vi.unstubAllEnvs();
  });

  const register = (redirectUri: string): Promise<Response> =>
    fetch(new URL("/register", fixture!.baseUrl), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: [redirectUri],
        client_name: "ChatGPT",
        token_endpoint_auth_method: "none",
      }),
    });

  const authorize = (redirectUri: string): Promise<Response> => {
    const url = new URL("/authorize", fixture!.baseUrl);
    url.searchParams.set("client_id", "mcp-client-1");
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "Mail.Read offline_access");
    url.searchParams.set("state", "chatgpt-state");
    url.searchParams.set("code_challenge", "X".repeat(43));
    url.searchParams.set("code_challenge_method", "S256");
    // ChatGPT appends the RFC 8707 resource indicator.
    url.searchParams.set("resource", fixture!.baseUrl);
    return fetch(url, { redirect: "manual" });
  };

  it("rejects the ChatGPT callback at /register and /authorize when not configured", async () => {
    vi.stubEnv(CHATGPT_REDIRECT_URIS_ENV, "");
    fixture = await startFullOauthFixture({ enableDynamicRegistration: true });

    expect((await register(CALLBACK)).status).toBe(400);
    expect((await authorize(CALLBACK)).status).toBe(400);
  });

  it("registers ChatGPT by DCR and redirects its /authorize to AAD with its callback", async () => {
    vi.stubEnv(CHATGPT_REDIRECT_URIS_ENV, CALLBACK);
    fixture = await startFullOauthFixture({ enableDynamicRegistration: true });

    const reg = await register(CALLBACK);
    expect(reg.status).toBe(201);
    const body = await reg.json();
    expect(body.redirect_uris).toEqual([CALLBACK]);
    expect(body.token_endpoint_auth_method).toBe("none");

    const resp = await authorize(CALLBACK);
    expect(resp.status).toBe(302);
    const location = new URL(resp.headers.get("location")!);
    expect(location.host).toBe("login.microsoftonline.com");
    expect(location.searchParams.get("redirect_uri")).toBe(CALLBACK);
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    // The RFC 8707 resource (our origin) is NOT forwarded to AAD.
    expect(location.searchParams.get("resource")).toBeNull();
  });

  it("still rejects another ChatGPT connector callback", async () => {
    vi.stubEnv(CHATGPT_REDIRECT_URIS_ENV, CALLBACK);
    fixture = await startFullOauthFixture({ enableDynamicRegistration: true });

    expect(
      (await register("https://chatgpt.com/connector/oauth/someone-else"))
        .status,
    ).toBe(400);
    expect(
      (await authorize("https://chatgpt.com/connector/oauth/someone-else"))
        .status,
    ).toBe(400);
  });

  it("fails the boot on a malformed OUTLOOK_MCP_CHATGPT_REDIRECT_URIS", async () => {
    vi.stubEnv(CHATGPT_REDIRECT_URIS_ENV, "https://attacker.example/callback");
    await expect(
      startFullOauthFixture({ enableDynamicRegistration: true }),
    ).rejects.toThrow(CHATGPT_REDIRECT_URIS_ENV);
  });

  it("advertises what ChatGPT needs and nothing it cannot honor", async () => {
    vi.stubEnv(CHATGPT_REDIRECT_URIS_ENV, CALLBACK);
    fixture = await startFullOauthFixture({ enableDynamicRegistration: true });

    const as = await (
      await fetch(
        new URL("/.well-known/oauth-authorization-server", fixture.baseUrl),
      )
    ).json();
    expect(as.code_challenge_methods_supported).toEqual(["S256"]);
    expect(as.registration_endpoint).toBe(`${fixture.baseUrl}/register`);
    expect(as.token_endpoint_auth_methods_supported).toEqual(["none"]);
    expect(as.client_id_metadata_document_supported).toBeUndefined();
    expect(as.authorization_response_iss_parameter_supported).toBeUndefined();

    const prm = await (
      await fetch(
        new URL("/.well-known/oauth-protected-resource", fixture.baseUrl),
      )
    ).json();
    expect(prm.resource).toBe(`${fixture.baseUrl}/mcp`);
    expect(prm.authorization_servers).toEqual([fixture.baseUrl]);
  });
});
