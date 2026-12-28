import type { Role } from "../api/client";

export const ROLE_LEVEL: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };

export function hasRole(role: Role | undefined, minimum: Role): boolean {
  if (!role) return false;
  return ROLE_LEVEL[role] >= ROLE_LEVEL[minimum];
}
