# Support Agent Protocol — TypeScript / Node.js SDK (`@supportagentprotocol/sdk`)

Zero-dependency Apache-2.0 TypeScript & Node.js 20+ SDK for making any Support or SRE AI agent (Vercel AI SDK, LangChain.js, OpenAI Agents JS, Mastra, Copilot extensions) **OSAP v1.0 Level 2 compliant**.

## Usage

```ts
import { argumentsSha256, buildManifest, buildActionProposal, OSAPClient } from "@supportagentprotocol/sdk";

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

// Pull egress-redacted handover context before taking over an incident
const context = await client.getCaseContext("INC0091201", "checkout-api");

const proposal = await client.proposeAction({
  capability: "apps.restart_revision",
  targetResource: "checkout-api",
  arguments: { app_name: "checkout-api" },
  rationale: "HTTP 503 worker_pool_wedged confirmed by live probe.",
  rollbackPlan: "Shift 100% traffic to prior healthy revision.",
});
const argsDigest = argumentsSha256({ app_name: "checkout-api" });
```

## Run Tests

```bash
npm test
```
