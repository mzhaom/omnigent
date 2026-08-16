/**
 * Typed client for the `/v1/me/harness-credentials` endpoints.
 * Mirrors `omnigent/server/routes/user_credentials.py`.
 *
 * These are the caller's OWN model / git credentials, projected into the
 * managed sandboxes their sessions launch — so their subscription
 * authenticates the agent instead of the deployment's shared key. Values are
 * write-only: the API returns names and a four-character hint, never the
 * secret.
 */

import { authenticatedFetch } from "./identity";

export interface HarnessCredential {
  /** Environment-variable name, e.g. `"CLAUDE_CODE_OAUTH_TOKEN"`. */
  name: string;
  /** Last four characters of the stored value, e.g. `"a1b2"`. */
  hint: string;
  /** Unix epoch seconds of the last write. */
  updated_at: number;
}

export interface HarnessCredentialList {
  data: HarnessCredential[];
  /**
   * Every credential name this server forwards to runners. Served by the
   * server rather than hardcoded here so the picker can't drift from the
   * harness list and offer a name that would silently never take effect.
   */
  supported: string[];
}

/**
 * Human labels for the credential names worth surfacing first. Names absent
 * from this map still appear — labelled by their raw variable name — so a
 * server that forwards something new stays usable without a UI release.
 */
export const CREDENTIAL_LABELS: Record<string, string> = {
  CLAUDE_CODE_OAUTH_TOKEN: "Claude subscription (claude setup-token)",
  ANTHROPIC_API_KEY: "Anthropic API key",
  CODEX_ACCESS_TOKEN: "Codex / ChatGPT workspace token",
  OPENAI_API_KEY: "OpenAI API key",
  GEMINI_API_KEY: "Gemini API key",
  GIT_TOKEN: "Git token (private repositories)",
  GIT_USERNAME: "Git username",
};

/** Fetch the caller's stored credentials and the supported name set. */
export async function listHarnessCredentials(): Promise<HarnessCredentialList> {
  const res = await authenticatedFetch("/v1/me/harness-credentials");
  if (!res.ok) throw new Error(`Failed to load credentials (${res.status})`);
  return (await res.json()) as HarnessCredentialList;
}

/**
 * Store or replace one credential.
 *
 * :param name: Environment-variable name.
 * :param value: The plaintext secret.
 * :returns: `{ ok: true }`, or `{ ok: false, error }` with the server's
 *     message so the form can show why it was rejected.
 */
export async function putHarnessCredential(
  name: string,
  value: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const res = await authenticatedFetch(`/v1/me/harness-credentials/${encodeURIComponent(name)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value }),
  });
  if (res.ok) return { ok: true };
  let error = `Failed to save credential (${res.status})`;
  try {
    const body = (await res.json()) as { error?: { message?: string }; detail?: string };
    error = body.error?.message ?? body.detail ?? error;
  } catch {
    // Non-JSON error body — keep the status-code message.
  }
  return { ok: false, error };
}

/** Delete one credential. */
export async function deleteHarnessCredential(name: string): Promise<boolean> {
  const res = await authenticatedFetch(`/v1/me/harness-credentials/${encodeURIComponent(name)}`, {
    method: "DELETE",
  });
  return res.ok;
}
