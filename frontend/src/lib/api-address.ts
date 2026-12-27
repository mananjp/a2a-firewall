/**
 * Where agents, n8n and identity providers reach the API of this installation.
 *
 * Without an address of its own (NEXT_PUBLIC_API_URL), that is the address of the dashboard:
 * its server passes /v1 and /scim on to the API.
 */
export function apiAddress(): string {
  return process.env.NEXT_PUBLIC_API_URL || (typeof window !== "undefined" ? window.location.origin : "");
}
