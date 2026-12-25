# Support Agent Protocol — TypeScript / Node.js SDK (`@supportagentprotocol/sdk`)

Zero-dependency Apache-2.0 TypeScript & Node.js 20+ SDK for making any Support or SRE AI agent (Vercel AI SDK, LangChain.js, OpenAI Agents JS, Mastra, Copilot extensions) **OSAP v1.1 Level 2 compliant**.

## Usage

```ts
import { buildManifest, buildActionProposal, OSAPClient } from "@supportagentprotocol/sdk";

const manifest = buildManifest({
  agent_id: "contoso.checkout-sre",
  agent_name: "checkout-sre",
  vendor: "Contoso SRE",
  provider: "a2a_v1",
  agent_version: "1.0.0",
  endpoint: "https://checkout-sre.contoso.com/a2a",
  auth_mode: "per_agent_hmac",
  allowed_resources: ["checkout-*"],
  capabilities: ["apps.probe_health", "apps.restart_revision"],
});

const client = new OSAPClient({
  baseUrl: "https://control-plane.example.com",
  tenantId: "tenant_example",
  agentKey: "checkout-sre",
  hmacSecret: process.env.OSAP_AGENT_SECRET!,
});

const proposal = await client.proposeAction({
  capability: "apps.restart_revision",
  targetResource: "checkout-api",
  arguments: { app_name: "checkout-api" },
  rationale: "HTTP 503 worker_pool_wedged confirmed by live probe.",
  rollbackPlan: "Shift 100% traffic to prior healthy revision.",
});
```

## Make One Approved Change Yourself (v1.1)

With a permit, your agent makes an approved change with its own tools. It has no write access before the approval and none afterwards.

```ts
const permit = await client.waitForPermit(proposal.permit_id); // a person approves, then the access opens
try {
  await restartTheService(permit.target_resource);             // exactly this change, and only until permit.until
} finally {
  await client.reportDone(proposal.permit_id, "Restarted it."); // the access closes at once
}
```

## Run Tests

```bash
npm test
```
