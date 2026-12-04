import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildManifest, buildActionProposal, computeManifestFingerprint, signRequestHeaders } from "../dist/index.mjs";

test("manifest fingerprint matches Python canonical SHA-256 byte-for-byte", () => {
  const fp = computeManifestFingerprint({
    provider: "microsoft_foundry",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    agent_name: "orders-sre-analyst",
    agent_version: "1.0.0",
    auth_mode: "entra_federated",
    capabilities: ["apps.update_env_vars", "apps.probe_health", "apps.diff_env_config", "apps.restart_revision"],
  });
  // Exact cross-language parity with conformance/sample-manifest.json
  assert.equal(fp, "7e01a081178595a5ce9c81bdb60a3f776721060407d0a4a2fb108b422afa2374");
});

test("buildManifest sets OSAP v1.0 defaults and deterministic fingerprint", () => {
  const m = buildManifest({
    agent_id: "contoso.checkout",
    agent_name: "checkout-sre",
    vendor: "Contoso",
    provider: "a2a_v1",
    agent_version: "1.0.0",
    endpoint: "https://checkout-sre.contoso.com/a2a/",
    allowed_resources: ["checkout-*"],
    capabilities: ["apps.restart_revision"],
  });
  assert.equal(m.osap_version, "1.0");
  assert.equal(m.write_posture, "zero_direct_write");
  assert.equal(m.manifest_fingerprint.length, 64);
});

test("signRequestHeaders computes valid neutral X-OSAP HMAC-SHA256 with timestamp and nonce", () => {
  const prop = buildActionProposal({
    agent_key: "checkout-sre",
    capability: "apps.restart_revision",
    target_resource: "checkout-api",
    rationale: "HTTP 503 confirmed.",
    rollback_plan: "Shift traffic to prior revision.",
  });
  const raw = JSON.stringify(prop);
  const hdrs = signRequestHeaders("checkout-sre", "secret-123", raw);
  const expected = "sha256=" + crypto.createHmac("sha256", "secret-123").update(`${hdrs["X-OSAP-Timestamp"]}.${raw}`, "utf8").digest("hex");
  assert.equal(hdrs["X-OSAP-Signature"], expected);
  assert.equal(hdrs["X-OSAP-Agent"], "checkout-sre");
});
