import crypto from "node:crypto";

export function computeManifestFingerprint(input) {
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

export function buildManifest(input) {
  const authMode = input.auth_mode ?? "entra_federated";
  const caps = input.capabilities ?? [];
  const endpoint = String(input.endpoint || "").replace(/\/+$/, "");
  return {
    osap_version: "1.0",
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

export function buildActionProposal(input) {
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

export function buildContinuityCapsule(input) {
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
    must_verify_before_write: true,
  };
}

function canonicalValue(val) {
  if (Array.isArray(val)) return val.map(canonicalValue);
  if (val && typeof val === "object") {
    const out = {};
    for (const k of Object.keys(val).sort()) {
      out[k] = canonicalValue(val[k]);
    }
    return out;
  }
  return val;
}

export function canonicalArgumentsJson(args) {
  return JSON.stringify(args && typeof args === "object" && !Array.isArray(args) ? canonicalValue(args) : {});
}

export function argumentsSha256(args) {
  return crypto.createHash("sha256").update(canonicalArgumentsJson(args), "utf8").digest("hex");
}

export function signRequestHeaders(agentKey, secret, rawBody) {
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

export class OSAPClient {
  constructor(opts) {
    this.baseUrl = String(opts.baseUrl || "").replace(/\/+$/, "");
    this.tenantId = opts.tenantId;
    this.agentKey = opts.agentKey;
    this.hmacSecret = opts.hmacSecret;
    this.oidcBearerToken = opts.oidcBearerToken;
    this.contained = false;
  }

  async _request(method, path, payload) {
    if (this.contained && method !== "GET") throw new Error("HTTP 403 CONTAINED: Agent halted by kill-switch.");
    const raw = payload !== undefined ? JSON.stringify(payload) : "";
    let headers;
    if (this.hmacSecret) {
      headers = signRequestHeaders(this.agentKey, this.hmacSecret, raw);
    } else if (this.oidcBearerToken) {
      headers = { "Content-Type": "application/json", Authorization: `Bearer ${this.oidcBearerToken}`, "X-OSAP-Agent": this.agentKey };
    } else {
      throw new Error("OSAPClient requires hmacSecret or oidcBearerToken.");
    }
    const resp = await fetch(`${this.baseUrl}${path}`, { method, headers, body: method === "GET" ? undefined : raw, redirect: "error" });
    const txt = await resp.text();
    if (!resp.ok) {
      if (txt.includes("CONTAINED")) this.contained = true;
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return txt ? JSON.parse(txt) : {};
  }

  async acquireLease(opts) {
    return this._request("POST", `/osap/v1/${this.tenantId}/leases/acquire`, {
      agent_key: this.agentKey,
      resource_key: opts.resourceKey,
      proposed_action: opts.proposedAction,
      case_reference: opts.caseReference ?? "",
      lease_seconds: opts.leaseSeconds ?? 90,
    });
  }

  async releaseLease(lockId, promoteQueued = false) {
    return this._request("POST", `/osap/v1/${this.tenantId}/leases/${encodeURIComponent(lockId)}/release`, {
      agent_key: this.agentKey,
      promote_queued: promoteQueued,
    });
  }

  async submitFinding(opts) {
    if (!opts.caseReference && !opts.targetResource) {
      throw new Error("submitFinding requires caseReference or targetResource.");
    }
    const payload = {
      agent_key: this.agentKey,
      vendor: opts.vendor ?? "",
      summary: opts.summary,
      confidence: opts.confidence ?? 0.8,
      observations: opts.observations ?? [],
      trust: "untrusted_external_agent_output",
    };
    if (opts.caseReference) payload.case_reference = opts.caseReference;
    if (opts.targetResource) payload.target_resource = opts.targetResource;
    return this._request("POST", `/osap/v1/${this.tenantId}/findings`, payload);
  }

  async getCaseContext(caseReference, targetResource) {
    const q = targetResource ? `?target_resource=${encodeURIComponent(targetResource)}` : "";
    return this._request("GET", `/osap/v1/${this.tenantId}/cases/${encodeURIComponent(caseReference)}/context${q}`);
  }

  async proposeAction(opts) {
    const proposal = buildActionProposal({
      agent_key: this.agentKey,
      capability: opts.capability,
      target_resource: opts.targetResource,
      arguments: opts.arguments,
      rationale: opts.rationale,
      rollback_plan: opts.rollbackPlan,
      case_reference: opts.caseReference,
    });
    return this._request("POST", `/osap/v1/${this.tenantId}/actions/propose`, proposal);
  }

  async handoffCapsule(capsule) {
    return this._request("POST", `/osap/v1/${this.tenantId}/capsules/handoff`, capsule);
  }

  async getTrustReceipt(caseReference) {
    return this._request("GET", `/osap/v1/${this.tenantId}/receipts/${encodeURIComponent(caseReference)}`);
  }
}
