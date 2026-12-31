export type Severity = "HIGH" | "MEDIUM" | "LOW";
export type Role = "admin" | "analyst" | "viewer";
export type UserStatus = "active" | "disabled";

export const ROLES: Role[] = ["admin", "analyst", "viewer"];

export interface SecurityEvent {
  id: string;
  timestamp: string;
  severity: Severity;
  title: string;
  description: string;
  assetHostname: string;
  assetIp: string;
  sourceIp: string;
  tags: string[];
  userId: string;
}

// The API never returns passwords or hashes, so the client-side type has no such field.
export interface User {
  id: string;
  email: string;
  role: Role;
  status: UserStatus;
  /** An admin chose the current password (new account or reset): the user must replace it first. */
  must_change_password: boolean;
}
