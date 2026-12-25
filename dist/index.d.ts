export interface ManifestInput {
  agent_id: string;
  agent_name: string;
  vendor: string;
  provider: string;
  agent_version: string;
  endpoint: string;
  auth_mode?: string;
  write_posture?: "zero_direct_write" | "legacy_direct_write";
  data_residency?: "global" | "eu" | "us";
  conformance_level?: 1 | 2 | 3;
  allowed_resources?: string[];
  capabilities?: string[];
  supports_kill_switch?: boolean;
  supports_continuity_capsule?: boolean;
}
export function computeManifestFingerprint(input: {
  provider: string;
  endpoint: string;
  agent_name: string;
  agent_version: string;
  auth_mode: string;
  capabilities: string[];
}): string;
export function buildManifest(input: ManifestInput): Record<string, unknown>;
export function buildActionProposal(input: {
  agent_key: string;
  capability: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  rationale: string;
  rollback_plan: string;
  case_reference?: string;
  stop_conditions?: string[];
}): Record<string, unknown>;
export function buildContinuityCapsule(input: {
  case_reference: string;
  from_agent_key: string;
  to_agent_key: string;
  resource_key: string;
  fence_version_issued: number;
  trigger_reason: string;
  checked_evidence: string[];
  current_hypothesis: string;
  actions_already_attempted?: string[];
}): Record<string, unknown>;
export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string>;
/** What an agent reads about its own permit (OSAP v1.1). */
export interface PermitStatus {
  permit_id: string;
  state: "waiting_for_approval" | "opening" | "open" | "closing" | "closed" | "finished" | "refused" | "expired" | "failed" | "stopped";
  may_change_now: boolean;
  change: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  next: string;
  until?: string;
  outcome?: "as_approved" | "nothing" | "more" | "unclear";
}

export function mayChangeNow(status: Partial<PermitStatus>, now?: number): boolean;
export class OSAPClient {
  contained: boolean;
  constructor(opts: { baseUrl: string; tenantId: string; agentKey: string; hmacSecret?: string; oidcBearerToken?: string });
  acquireLease(opts: { resourceKey: string; proposedAction: string; caseReference?: string; leaseSeconds?: number }): Promise<Record<string, unknown>>;
  releaseLease(lockId: string, promoteQueued?: boolean): Promise<Record<string, unknown>>;
  submitFinding(opts: { caseReference?: string; targetResource?: string; summary: string; confidence?: number; observations?: string[]; vendor?: string }): Promise<Record<string, unknown>>;
  proposeAction(opts: { capability: string; targetResource: string; arguments?: Record<string, unknown>; rationale: string; rollbackPlan: string; caseReference?: string }): Promise<Record<string, unknown>>;
  permitStatus(permitId: string, waitSeconds?: number): Promise<PermitStatus>;
  waitForPermit(permitId: string, opts?: { timeoutMs?: number; pauseMs?: number }): Promise<PermitStatus>;
  reportDone(permitId: string, note?: string): Promise<PermitStatus>;
  handoffCapsule(capsule: Record<string, unknown>): Promise<Record<string, unknown>>;
  getTrustReceipt(caseReference: string): Promise<Record<string, unknown>>;
}
