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
}) {
  return {
    capsule_id: `cap_${crypto.randomBytes(8).toString("hex")}`,
    case_reference: input.case_reference,
    from_agent_key: input.from_agent_key,
    to_agent_key: input.to_agent_key,
    resource_key: input.resource_key,
    fence_version_issued: input.fence_version_issued,
    trigger_reason: input.trigger_reason,
    checked_evidence: input.checked_evidence,
    actions_already_attempted: input.actions_already_attempted ?? [],
    current_hypothesis: input.current_hypothesis,
    must_verify_before_write: true as const,
  };
}

export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string> {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const sig = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`, "utf8").digest("hex");
  return {
    "Content-Type": "application/json",
    "X-OSAP-Agent": agentKey,
    "X-OSAP-Timestamp": ts,
    "X-OSAP-Nonce": nonce,
    "X-OSAP-Signature": `sha256=${sig}`,
  };
}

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

/** True only while the agent's own permit is open. Check it right before the change. */
export function mayChangeNow(status: Partial<PermitStatus>, now: number = Date.now()): boolean {
  const until = /(Z|[+-]\d\d:\d\d)$/.test(status.until ?? "") ? Date.parse(status.until!) : NaN;
  return status.may_change_now === true && status.state === "open" && now < until;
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

  private async request(method: "GET" | "POST", path: string, payload?: Record<string, unknown>) {
    if (this.contained && method !== "GET") throw new Error("HTTP 403 CONTAINED: Agent halted by kill-switch.");
    const raw = payload !== undefined ? JSON.stringify(payload) : "";
    let headers: Record<string, string>;
    if (this.hmacSecret) {
      headers = signRequestHeaders(this.agentKey, this.hmacSecret, raw);
    } else if (this.oidcBearerToken) {
      headers = { "Content-Type": "application/json", Authorization: `Bearer ${this.oidcBearerToken}`, "X-OSAP-Agent": this.agentKey };
    } else {
      throw new Error("OSAPClient requires hmacSecret or oidcBearerToken.");
    }
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: method === "GET" ? undefined : raw,
      redirect: "error",
    });
    const txt = await resp.text();
    if (!resp.ok) {
      if (txt.includes("CONTAINED") || txt.includes("EXTERNAL_AGENT_BLOCKED")) this.contained = true;
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return txt ? JSON.parse(txt) : {};
  }

  async acquireLease(opts: { resourceKey: string; proposedAction: string; caseReference?: string; leaseSeconds?: number }) {
    return this.request("POST", `/osap/v1/${this.tenantId}/leases/acquire`, {
      agent_key: this.agentKey,
      resource_key: opts.resourceKey,
      proposed_action: opts.proposedAction,
      case_reference: opts.caseReference ?? "",
      lease_seconds: opts.leaseSeconds ?? 90,
    });
  }

  async releaseLease(lockId: string, promoteQueued = false) {
    return this.request("POST", `/osap/v1/${this.tenantId}/leases/${encodeURIComponent(lockId)}/release`, {
      agent_key: this.agentKey,
      promote_queued: promoteQueued,
    });
  }

  async submitFinding(opts: { caseReference?: string; targetResource?: string; summary: string; confidence?: number; observations?: string[]; vendor?: string }) {
    if (!opts.caseReference && !opts.targetResource) {
      throw new Error("submitFinding requires caseReference or targetResource.");
    }
    const payload: Record<string, unknown> = {
      agent_key: this.agentKey,
      vendor: opts.vendor ?? "",
      summary: opts.summary,
      confidence: opts.confidence ?? 0.8,
      observations: opts.observations ?? [],
      trust: "untrusted_external_agent_output",
    };
    if (opts.caseReference) payload.case_reference = opts.caseReference;
    if (opts.targetResource) payload.target_resource = opts.targetResource;
    return this.request("POST", `/osap/v1/${this.tenantId}/findings`, payload);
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
    return this.request("POST", `/osap/v1/${this.tenantId}/actions/propose`, proposal);
  }

  /** May this agent make its approved change now? (v1.1) */
  async permitStatus(permitId: string, waitSeconds: number = 0): Promise<PermitStatus> {
    const wait = waitSeconds ? `?wait=${Math.max(0, Math.min(20, Math.floor(waitSeconds)))}` : "";
    return this.request("GET", `/osap/v1/${this.tenantId}/permits/${encodeURIComponent(permitId)}${wait}`);
  }

  /** Wait for the approval and for the access. Throws when there will be none. (v1.1) */
  async waitForPermit(permitId: string, opts: { timeoutMs?: number; pauseMs?: number } = {}): Promise<PermitStatus> {
    const end = Date.now() + (opts.timeoutMs ?? 900_000);
    for (;;) {
      const status = await this.permitStatus(permitId, 20);
      if (mayChangeNow(status)) return status;
      if (status.state !== "waiting_for_approval" && status.state !== "opening") throw new Error(`PERMIT_ENDED: ${status.next || status.state}`);
      if (Date.now() >= end) throw new Error("PERMIT_TIMEOUT: Nobody approved the change in time.");
      await new Promise((resolve) => setTimeout(resolve, opts.pauseMs ?? 5_000));
    }
  }

  /** End the permit. The access closes at once. Call it also when the change was not made. (v1.1) */
  async reportDone(permitId: string, note: string = ""): Promise<PermitStatus> {
    return this.request("POST", `/osap/v1/${this.tenantId}/permits/${encodeURIComponent(permitId)}/done`, { note });
  }

  async handoffCapsule(capsule: Record<string, unknown>) {
    return this.request("POST", `/osap/v1/${this.tenantId}/capsules/handoff`, capsule);
  }

  async getTrustReceipt(caseReference: string) {
    return this.request("GET", `/osap/v1/${this.tenantId}/receipts/${encodeURIComponent(caseReference)}`);
  }
}
