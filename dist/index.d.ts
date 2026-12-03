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
export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string>;
export class OSAPClient {
  contained: boolean;
  constructor(opts: { baseUrl: string; tenantId: string; agentKey: string; hmacSecret?: string; oidcBearerToken?: string });
  proposeAction(opts: { capability: string; targetResource: string; arguments?: Record<string, unknown>; rationale: string; rollbackPlan: string; caseReference?: string }): Promise<Record<string, unknown>>;
}
