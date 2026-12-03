import crypto from "node:crypto";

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

export interface ActionProposalInput {
  agent_key: string;
  capability: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  rationale: string;
  rollback_plan: string;
  case_reference?: string;
  stop_conditions?: string[];
}

export function computeManifestFingerprint(input: {
  provider: string;
  endpoint: string;
  agent_name: string;
  agent_version: string;
  auth_mode: string;
  capabilities: string[];
}): string {
  const canonical = JSON.stringify({
    agent_name: String(input.agent_name || "").trim(),
    agent_version: String(input.agent_version || "").trim(),
    auth_mode: String(input.auth_mode || "").trim().toLowerCase(),
    capabilities: [...(input.capabilities || [])].map((c) => String(c).trim()).filter(Boolean).sort(),
    endpoint: String(input.endpoint || "").trim().replace(/\/+$/, "").toLowerCase(),
    provider: String(input.provider || "").trim().toLowerCase(),
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function buildManifest(input: ManifestInput) {
  const authMode = input.auth_mode ?? "entra_federated";
  const caps = input.capabilities ?? [];
  const endpoint = input.endpoint.replace(/\/+$/, "");
  return {
    osap_version: "1.0" as const,
    agent_id: input.agent_id,
    agent_name: input.agent_name,
    vendor: input.vendor,
    provider: input.provider,
    agent_version: input.agent_version,
    endpoint,
    auth_mode: authMode,
    write_posture: input.write_posture ?? "zero_direct_write",
    data_residency: input.data_residency ?? "global",
    conformance_level: input.conformance_level ?? 2,
    allowed_resources: input.allowed_resources ?? [],
    capabilities: caps,
    supports_kill_switch: input.supports_kill_switch ?? true,
    supports_continuity_capsule: input.supports_continuity_capsule ?? false,
    manifest_fingerprint: computeManifestFingerprint({
      provider: input.provider,
      endpoint,
      agent_name: input.agent_name,
      agent_version: input.agent_version,
      auth_mode: authMode,
      capabilities: caps,
    }),
  };
}

export function buildActionProposal(input: ActionProposalInput) {
  return {
    agent_key: input.agent_key,
    capability: input.capability,
    target_resource: input.target_resource,
    arguments: input.arguments ?? {},
    rationale: input.rationale,
    rollback_plan: input.rollback_plan,
    case_reference: input.case_reference ?? "",
    stop_conditions: input.stop_conditions ?? [],
    idempotency_key: crypto.randomBytes(16).toString("hex"),
  };
}

export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string> {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const sig = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`, "utf8").digest("hex");
  return {
    "Content-Type": "application/json",
    "X-CaseZero-Agent": agentKey,
    "X-CaseZero-Timestamp": ts,
    "X-CaseZero-Nonce": nonce,
    "X-CaseZero-Signature": `sha256=${sig}`,
  };
}

export class OSAPClient {
  private readonly baseUrl: string;
  private readonly tenantId: string;
  private readonly agentKey: string;
  private readonly hmacSecret?: string;
  private readonly oidcBearerToken?: string;
  public contained = false;

  constructor(opts: { baseUrl: string; tenantId: string; agentKey: string; hmacSecret?: string; oidcBearerToken?: string }) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.tenantId = opts.tenantId;
    this.agentKey = opts.agentKey;
    this.hmacSecret = opts.hmacSecret;
    this.oidcBearerToken = opts.oidcBearerToken;
  }

  private async post(path: string, payload: Record<string, unknown>) {
    if (this.contained) throw new Error("HTTP 403 CONTAINED: Agent halted by kill-switch.");
    const raw = JSON.stringify(payload);
    let headers: Record<string, string>;
    if (this.hmacSecret) {
      headers = signRequestHeaders(this.agentKey, this.hmacSecret, raw);
    } else if (this.oidcBearerToken) {
      headers = { "Content-Type": "application/json", Authorization: `Bearer ${this.oidcBearerToken}`, "X-CaseZero-Agent": this.agentKey };
    } else {
      throw new Error("OSAPClient requires hmacSecret or oidcBearerToken.");
    }
    const resp = await fetch(`${this.baseUrl}${path}`, { method: "POST", headers, body: raw, redirect: "error" });
    const txt = await resp.text();
    if (!resp.ok) {
      if (txt.includes("CONTAINED")) this.contained = true;
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return txt ? JSON.parse(txt) : {};
  }

  async proposeAction(opts: {
    capability: string;
    targetResource: string;
    arguments?: Record<string, unknown>;
    rationale: string;
    rollbackPlan: string;
    caseReference?: string;
  }) {
    const proposal = buildActionProposal({
      agent_key: this.agentKey,
      capability: opts.capability,
      target_resource: opts.targetResource,
      arguments: opts.arguments,
      rationale: opts.rationale,
      rollback_plan: opts.rollbackPlan,
      case_reference: opts.caseReference,
    });
    return this.post(`/agent-api/${this.tenantId}/actions/propose`, proposal);
  }
}
