/** Granular RBAC permission keys enforced across Vichar admin & moderation routes. */
export const ALL_PERMISSIONS = [
  "platform:admin",
  "stats:read",
  "roles:read",
  "roles:manage",
  "users:read",
  "users:assign_roles",
  "users:verify",
  "users:suspend",
  "users:delete",
  "posts:delete_any",
  "comments:delete_any",
] as const;

export type Permission = (typeof ALL_PERMISSIONS)[number];

export interface PermissionInfo {
  readonly key: Permission;
  readonly label: string;
  readonly category: "Platform" | "Roles" | "Users" | "Moderation";
  readonly description: string;
}

/** Human-readable permission catalog served by `GET /api/admin/permissions`. */
export const PERMISSION_CATALOG: readonly PermissionInfo[] = [
  {
    key: "platform:admin",
    label: "Platform Admin (Full Access)",
    category: "Platform",
    description: "Unrestricted administrative control across all roles, users, and moderation.",
  },
  {
    key: "stats:read",
    label: "View Platform Stats & Audit Logs",
    category: "Platform",
    description: "Access overview metrics and recent administrative audit history.",
  },
  {
    key: "roles:read",
    label: "View Roles",
    category: "Roles",
    description: "List roles, their permissions, and assigned members.",
  },
  {
    key: "roles:manage",
    label: "Create & Edit Roles",
    category: "Roles",
    description: "Create, update, and delete custom permission roles.",
  },
  {
    key: "users:read",
    label: "View Users Directory",
    category: "Users",
    description: "Search and inspect user accounts in the Admin Console.",
  },
  {
    key: "users:assign_roles",
    label: "Assign User Roles",
    category: "Users",
    description: "Attach or remove roles on user accounts.",
  },
  {
    key: "users:verify",
    label: "Grant Blue Verification Badge",
    category: "Users",
    description: "Grant or revoke verified blue checkmarks on user profiles.",
  },
  {
    key: "users:suspend",
    label: "Suspend & Unsuspend Users",
    category: "Users",
    description: "Suspend abusive accounts and immediately revoke active sessions.",
  },
  {
    key: "users:delete",
    label: "Delete Users",
    category: "Users",
    description: "Permanently remove user accounts and their content.",
  },
  {
    key: "posts:delete_any",
    label: "Moderate Any Post",
    category: "Moderation",
    description: "Delete any post across the platform.",
  },
  {
    key: "comments:delete_any",
    label: "Moderate Any Reply",
    category: "Moderation",
    description: "Delete any reply or comment thread across the platform.",
  },
];

/** Expands `platform:admin` into the full deduplicated permission set. */
export function expandEffectivePermissions(raw: readonly Permission[]): Permission[] {
  if (raw.includes("platform:admin")) {
    return [...ALL_PERMISSIONS];
  }
  return Array.from(new Set(raw));
}

export function hasPermission(granted: readonly Permission[], required: Permission): boolean {
  return granted.includes("platform:admin") || granted.includes(required);
}

export function hasAnyPermission(
  granted: readonly Permission[],
  required: readonly Permission[],
): boolean {
  if (granted.includes("platform:admin")) {
    return true;
  }
  return required.some((perm) => granted.includes(perm));
}
