import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { buildManifest, buildActionProposal, computeManifestFingerprint, mayChangeNow, OSAPClient, signRequestHeaders } from "../dist/index.mjs";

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

test("OSAPClient target-only submitFinding calls canonical route", async () => {
  const seen = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : null });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", hmacSecret: "sec" });
    const res = await cli.submitFinding({ targetResource: "orders-api", summary: "Pool exhausted" });
    assert.equal(res.ok, true);
    assert.equal(seen[0].url, "/osap/v1/t1/findings");
    assert.equal(seen[0].body.target_resource, "orders-api");
    assert.equal(seen[0].body.case_reference, undefined);
  } finally {
    srv.close();
  }
});

test("OSAPClient waits for its permit, ends it, and halts when it is blocked", async () => {
  const opened = { state: "open", may_change_now: true, until: "2999-01-01T00:00:00Z" };
  const answers = [[200, { state: "waiting_for_approval", may_change_now: false }], [200, opened], [200, { state: "closing", may_change_now: false }],
    [200, { state: "refused", may_change_now: false, next: "A person refused it." }], [403, { detail: "EXTERNAL_AGENT_BLOCKED: Agent status is 'quarantined'." }]];
  const seen = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push(`${req.method} ${req.url}`);
      const [code, body] = answers.shift();
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const cli = new OSAPClient({ baseUrl: `http://127.0.0.1:${srv.address().port}`, tenantId: "t1", agentKey: "checkout-sre", hmacSecret: "sec" });
    assert.deepEqual(await cli.waitForPermit("prm_1", { pauseMs: 1 }), opened);
    await cli.reportDone("prm_1", "Restarted it.");
    assert.deepEqual(seen, ["GET /osap/v1/t1/permits/prm_1?wait=20", "GET /osap/v1/t1/permits/prm_1?wait=20", "POST /osap/v1/t1/permits/prm_1/done"]);
    await assert.rejects(cli.waitForPermit("prm_1", { pauseMs: 1 }), /A person refused it/);
    await assert.rejects(cli.permitStatus("prm_1"), /EXTERNAL_AGENT_BLOCKED/);
    assert.equal(cli.contained, true);
  } finally {
    srv.close();
  }
  assert.equal(mayChangeNow({ ...opened, until: "2020-01-01T00:00:00Z" }), false);
  assert.equal(mayChangeNow({ state: "open", may_change_now: true }), false);
  assert.equal(mayChangeNow({ ...opened, state: "closing" }), false);
});
