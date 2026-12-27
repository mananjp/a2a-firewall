const ROLE_NAMES: Record<string, string> = {
  owner: "Owner",
  admin: "Administrator",
  security_admin: "Security administrator",
  soc_analyst: "SOC analyst",
  auditor: "Auditor (read-only)",
  developer: "Developer",
  viewer: "Viewer",
};

/** Built-in roles that can be assigned, least access first. */
export const ASSIGNABLE_ROLES = [
  "viewer",
  "developer",
  "auditor",
  "soc_analyst",
  "security_admin",
  "admin",
];

/** Readable name of a built-in role. Custom roles are already named by people. */
export function roleName(role: string): string {
  return ROLE_NAMES[role] ?? role;
}
