import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { argumentsSha256, buildManifest, buildActionProposal, computeManifestFingerprint, OSAPClient, signRequestHeaders } from "../dist/index.mjs";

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

test("argumentsSha256 matches Python and C# canonical SHA-256 byte-for-byte", () => {
  const h1 = argumentsSha256({ min_replicas: 4, app_name: "orders-api" });
  const h2 = argumentsSha256({ app_name: "orders-api", min_replicas: 4 });
  assert.equal(h1, h2);
  assert.equal(h1, "430e7d86b62ad814ac47ae0736916b332dc938b96f008964aa798573083076b6");
});

test("OSAPClient getCaseContext and target-only submitFinding call canonical routes", async () => {
  const seen = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : null });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(req.method === "GET" ? { handover_type: "osap.case_context.v1", case_reference: "INC-9" } : { ok: true, case_auto_created: true }));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", hmacSecret: "sec" });
    const ctx = await cli.getCaseContext("INC-9", "orders-api");
    assert.equal(ctx.handover_type, "osap.case_context.v1");
    const res = await cli.submitFinding({ targetResource: "orders-api", summary: "Pool exhausted" });
    assert.equal(res.case_auto_created, true);
    assert.equal(seen[0].url, "/osap/v1/t1/cases/INC-9/context?target_resource=orders-api");
    assert.equal(seen[1].body.target_resource, "orders-api");
    assert.equal(seen[1].body.case_reference, undefined);
  } finally {
    srv.close();
  }
});
