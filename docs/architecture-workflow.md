# Architecture & Inline Governance Deep-Dive

This document provides an engineering-level security reference for the **Zero-Trust Agent Execution Perimeter** implemented in this repository. It examines the control-plane and data-plane mechanics connecting **Vertex AI Agent Engine**, **Google Cloud Agent Registry**, **Agent Gateway**, **Identity-Aware Proxy (IAP)**, **Model Armor**, and **Sensitive Data Protection (Cloud DLP)**.

---

## 1. Defense-in-Depth Layer Mapping (7-Layer Agent Governance Model)

Traditional network firewalls inspect IP 5-tuples and TLS handshakes, leaving autonomous agent-to-tool JSON-RPC payloads uninspected and vulnerable to confused-deputy escalation, indirect prompt injection, and PII exfiltration. This architecture enforces controls across every layer of the stack:

| Governance Layer | Traditional OSI Equivalent | Google Cloud Enforcement Mechanism | Security Objective |
| :--- | :--- | :--- | :--- |
| **Network Isolation** | Layers 3–4 (Network / Transport) | `governed-agent-vpc`, `agent-private-subnet` (`10.128.0.0/20`), PSC Network Attachments (`gateway-egress-na`, `gateway-egress-services-na`) | Eliminates uncontrolled public egress; binds Agent Gateway egress to an isolated private VPC boundary with `ACCEPT_AUTOMATIC` PSC interfaces. |
| **Proxy & Traffic Mediation** | Layer 7 (Session / HTTP Proxy) | Regional Google-Managed Agent Gateway (`gateway-egress`, `AGENT_TO_ANYWHERE`) | Forces all outbound Reasoning Engine traffic through a centralized regional L7 Envoy-based Policy Enforcement Point (PEP). |
| **Cryptographic Workload Identity** | Identity Layer (SPIFFE / OIDC) | Vertex AI Agent Identity (`agents.global.org-<ORGANIZATION_ID>.system.id.goog`) + `REQUEST_AUTHZ` IAP Extension (`gateway-egress-iap-ext`) | Cryptographically binds each Reasoning Engine instance to a non-spoofable SPIFFE principal and verifies `roles/iap.egressor` per target MCP server UUID. |
| **Service & Schema Governance** | Discovery Layer (Catalog) | Regional Agent Registry (`agentregistry.googleapis.com`) | Prevents shadow tool execution by resolving destinations exclusively from governed `McpServer` (`JSONRPC` + `TOOL_SPEC`) and `Endpoint` projections. |
| **Semantic Content Safety** | Payload Layer (AI Guardrails) | `CONTENT_AUTHZ` Model Armor Extension (`gateway-egress-ma-authz`) + Vertex AI Global Floor Settings (`AI_PLATFORM`) | Blocks prompt injection, jailbreaks, malicious URIs, and RAI violations inline (`HTTP 403` / Custom Code `799` on requests, `798` on responses). |
| **Data Privacy & Tokenization** | Data Layer (DLP / SDP) | Cloud DLP Inspect (`agw-ssn-inspect-template`) & De-identify (`agw-ssn-redaction-template`) | Replaces sensitive PII (`US_SOCIAL_SECURITY_NUMBER`, `CREDIT_CARD_NUMBER`, `PHONE_NUMBER`, `EMAIL_ADDRESS`) inline with infoType surrogates before tool execution. |
| **Application Execution** | Application Layer (MCP) | Cloud Run FastMCP Microservice (`agents-everywhere-sample-tool`) + `roles/run.invoker` | Validates strict Pydantic JSON-RPC 2.0 `tools/call` schemas on root `POST /` and enforces secondary Cloud Run IAM checks. |

---

## 2. Control Plane vs. Data Plane Separation

```mermaid
flowchart TB
    subgraph ControlPlane["Control Plane (Provisioning, Discovery & Policy)"]
        TF["Terraform Root Orchestrator"]
        AR["Agent Registry API\n(v1alpha /services, /mcpServers)"]
        IAP_CP["IAP Policy Control Plane\n(:setIamPolicy on mcpServers/UUID)"]
        MA_CP["Model Armor & Cloud DLP Templates\n(agw-request-template / agw-response-template)"]
        FLOOR["Vertex AI Floor Setting\n(global AI_PLATFORM inspect_and_block)"]
    end

    subgraph DataPlane["Data Plane (Runtime Zero-Trust Execution Path)"]
        RE["Vertex AI Agent Engine\n(hello-world-agent / INSTANCE_ID)"]
        AGW["Agent Gateway (gateway-egress)\nAGENT_TO_ANYWHERE"]
        PEP_IAP["Service Extension: REQUEST_AUTHZ\n(gateway-egress-iap-ext -> iap.googleapis.com)"]
        PEP_MA["Service Extension: CONTENT_AUTHZ\n(gateway-egress-ma-authz -> modelarmor.rep)"]
        PSC["PSC Network Attachment\n(gateway-egress-services-na)"]
        MCP["Cloud Run MCP Tool Server\n(agents-everywhere-sample-tool)"]
    end

    TF -->|"Provisions"| AGW
    TF -->|"Provisions"| MA_CP
    TF -->|"Configures"| FLOOR
    AR -.->|"1. Tool URI Lookup"| RE
    AR -.->|"Projects McpServer UUID"| IAP_CP
    IAP_CP -.->|"Evaluated by"| PEP_IAP
    MA_CP -.->|"Evaluated by"| PEP_MA

    RE -->|"2. Outbound JSON-RPC + Bearer OIDC"| AGW
    AGW -->|"3. Header AuthZ Check"| PEP_IAP
    PEP_IAP -->|"4. Body Stream Sanitization"| PEP_MA
    PEP_MA -->|"5. Sanitized Request"| PSC
    PSC -->|"6. Authorized Invocation"| MCP
```

### Key Architectural Invariants
1. **Fail-Closed Authorization (`fail_open = false`)**: In `terraform/gateway/main.tf`, `google_network_services_authz_extension.iap_authz_extension` explicitly sets `fail_open = false` with a `3s` timeout. If the IAP authorization service is unreachable or rejects the identity token, the Agent Gateway drops the request immediately rather than permitting unverified egress.
2. **Staged Rollout via `iamEnforcementMode`**: During initial infrastructure bring-up (`enable_iap_enforcement = false`), the IAP extension sets `metadata.iamEnforcementMode = "DRY_RUN"`, allowing operators to audit telemetry and validate registry discovery before switching to active blocking (`iamEnforcementMode = null` when `enable_iap_enforcement = true`).
3. **Regional Endpoint (REP) Residency**: The Model Armor `CONTENT_AUTHZ` callout targets the regional endpoint `modelarmor.<REGION>.rep.googleapis.com`, keeping payload inspection localized to the deployment region (`us-central1`) for low latency and regional data residency compliance.

---

## 3. SPIFFE Workload Identity & Least-Privilege IAM Matrix

When deployed with `--agent-identity`, Vertex AI Agent Engine provisions a dedicated cryptographic workload identity under the organization-scoped trust domain `agents.global.org-<ORGANIZATION_ID>.system.id.goog`.

### Principal Hierarchy
* **Project-Wide Principal Set** (used for shared discovery & baseline startup permissions):
  ```text
  principalSet://agents.global.org-<ORGANIZATION_ID>.system.id.goog/attribute.platformContainer/aiplatform/projects/<PROJECT_NUMBER>
  ```
* **Instance-Specific Workload Principal** (used for zero-trust per-agent tool authorization):
  ```text
  principal://agents.global.org-<ORGANIZATION_ID>.system.id.goog/resources/aiplatform/projects/<PROJECT_NUMBER>/locations/<REGION>/reasoningEngines/<INSTANCE_ID>
  ```

### Complete Identity & Access Management (IAM) Reference

| Principal / Identity | Target Scope | Granted Role(s) | Provisioned By | Architectural Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `service-<PROJECT_NUMBER>@gcp-sa-aiplatform.iam.gserviceaccount.com` | Project | `roles/compute.networkAdmin`, `roles/modelarmor.user` | `terraform/main.tf`, `module.model_armor` | Allows Vertex AI control plane to attach PSC interfaces and invoke integrated Model Armor floor settings. |
| `service-<PROJECT_NUMBER>@gcp-sa-aiplatform-re.iam.gserviceaccount.com` | Project & Regional Registry | `roles/compute.networkAdmin`, `roles/iam.serviceAccountTokenCreator`, `roles/iap.egressor` | `terraform/main.tf`, `module.registry` | Enables Reasoning Engine runtime service agent to mint OIDC tokens and traverse regional Agent Registry IAP boundaries. |
| `service-<PROJECT_NUMBER>@gcp-sa-dep.iam.gserviceaccount.com` | Project | `roles/container.admin`, `roles/modelarmor.calloutUser`, `roles/modelarmor.user`, `roles/serviceusage.serviceUsageConsumer` | `module.model_armor`, `module.gateway` | Authorizes Google-managed Service Extensions data plane (`gcp-sa-dep` & gateway card SA) to execute inline Model Armor callouts. |
| `service-<PROJECT_NUMBER>@gcp-sa-modelarmor.iam.gserviceaccount.com` | Project | `roles/dlp.user`, `roles/dlp.reader` | `module.model_armor` | Allows Model Armor templates to read and execute Advanced Sensitive Data Protection (Cloud DLP) inspect and de-identify templates. |
| **Agent Principal Set** (`principalSet://.../projects/<PROJECT_NUMBER>`) | Project & Regional Registry | `roles/agentregistry.viewer`, `roles/browser`, `roles/iap.egressor` | `terraform/main.tf`, `module.registry`, CLI | Enables ADK container initialization (`resourcemanager.projects.get`) and read-only lookup of `/mcpServers` and `/services` in Agent Registry. |
| **Agent Instance Principal** (`principal://.../reasoningEngines/<INSTANCE_ID>`) | Cloud Run (`agents-everywhere-sample-tool`) | `roles/run.invoker` | `gcloud run services add-iam-policy-binding` | Permits the specific Reasoning Engine instance to invoke the downstream Cloud Run MCP microservice. |
| **Agent Instance Principal** (`principal://.../reasoningEngines/<INSTANCE_ID>`) | IAP MCP Server (`mcpServers/<MCP_SERVER_UUID>`) | `roles/iap.egressor` | IAP REST `:setIamPolicy` | **Core Zero-Trust Gate**: Authorizes the specific agent instance to egress through `gateway-egress` to this specific MCP server resource. |
| **Agent Instance Principal** (`principal://.../reasoningEngines/<INSTANCE_ID>`) | Compute Default SA (`<PROJECT_NUMBER>-compute@...`) | `roles/iam.serviceAccountTokenCreator` | `gcloud iam service-accounts add-iam-policy-binding` | Supports Route A fallback OIDC token minting via IAM Credentials API when impersonation routing is explicitly requested. |

---

## 4. Dual OIDC Identity Routing (`fetch_oidc_token`)

In `agents/hello_agent/app/agent.py`, outbound tool calls support two distinct identity acquisition pathways depending on runtime environment and target URL parameters:

```mermaid
flowchart TD
    Start["fetch_oidc_token(target_audience)"] --> Parse["Extract Audience Origin\n(https://host) & Query Params"]
    Parse --> CheckMode{"Route Selection:\nforce_impersonation == True\nOR '/impersonate' in path\nOR ?auth=impersonate\nOR OIDC_ROUTING_MODE=impersonate?"}

    CheckMode -->|"No (Default: Route B)"| Native["Route B: Native Workload Identity\ngoogle.oauth2.id_token.fetch_id_token(request, audience)"]
    Native --> NativeOK{"Token Minted via\nMetadata Server?"}
    NativeOK -->|"Yes"| ReturnToken["Attach Header:\nAuthorization: Bearer <OIDC_TOKEN>"]
    NativeOK -->|"No"| MockFallback["Log Warning & Return\nmock-oidc-identity-token (Local Unit Tests)"]

    CheckMode -->|"Yes (Route A)"| CheckSA{"MCP_INVOKER_SA_EMAIL\nConfigured?"}
    CheckSA -->|"Yes"| Impersonate["Route A: IAM Credentials Impersonation\nimpersonated_credentials.IDTokenCredentials"]
    CheckSA -->|"No"| Native
    Impersonate --> ReturnToken
```

* **Route B (Native Identity Route — Production Default)**: Queries the Reasoning Engine metadata server directly to mint an OIDC token representing the agent's native identity without distributing static keys or requiring intermediate service account hops. Note that patching the Reasoning Engine with `GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN=false` and `GOOGLE_API_PREVENT_AGENT_TOKEN_SHARING_FOR_GCP_SERVICES=false` enables standard HTTP Bearer token transmission across the Agent Gateway proxy chain.
* **Route A (Impersonation Route — Optional Compatibility)**: Uses `impersonated_credentials.IDTokenCredentials` against `MCP_INVOKER_SA_EMAIL` (requiring `roles/iam.serviceAccountTokenCreator` on the target service account) for legacy backends that only accept `*.gserviceaccount.com` principals.

---

## 5. Agent Registry Projection Model

Google Cloud Agent Registry separates **administrative registration** (writable `Service` resources) from **consumer discovery & policy attachment** (read-only projected resources):

1. **Writable Input (`projects/<PROJECT_ID>/locations/<REGION>/services/<SERVICE_ID>`)**:
   * Providing `mcpServerSpec` (`--mcp-server-spec-type=tool-spec`) automatically projects a read-only **`McpServer`** resource with a system-generated `registryResource` UUID (`projects/<PROJECT_ID>/locations/<REGION>/mcpServers/agentregistry-00000000-...`).
   * Providing `agentSpec` (`--agent-spec-type=no-spec`) projects a read-only **`Agent`** resource (`projects/<PROJECT_ID>/locations/<REGION>/agents/agentregistry-...`).
   * Providing `endpointSpec` (`--endpoint-spec-type=no-spec`, used in `terraform/registry/scripts/register_endpoints.sh.tpl` for core Google APIs) projects a read-only **`Endpoint`** resource.
2. **Why Projection Type Matters for IAP Enforcement**:
   * Fine-grained IAP MCP policies (`iap_web/agentRegistry/mcpServers/<MCP_SERVER_UUID>:setIamPolicy`) attach exclusively to **`McpServer`** projections.
   * Consequently, `resolve_tool_uri()` in `agents/hello_agent/app/agent.py` queries `GET /v1alpha/.../mcpServers` first so that discovery aligns directly with the IAP-governed `McpServer` resource, falling back to `GET /v1alpha/.../services/<tool_name>` only if needed.

---

## 6. Inline Content Safety & Sensitive Data Protection Pipeline

When `enable_model_armor = true`, two complementary enforcement layers activate:

### Layer 1: Vertex AI Integrated Floor Settings (`google_model_armor_floorsetting`)
* Scope: `projects/<PROJECT_ID>/locations/global` with `integrated_services = ["AI_PLATFORM"]`.
* Enforcement: `inspect_and_block = true` (controlled via `vertex_ai_inspect_only = false`) with Cloud Logging enabled.
* Protects direct model inference calls across Vertex AI against Hate Speech, Harassment, Sexually Explicit, Dangerous content (`MEDIUM_AND_ABOVE`), Prompt Injection / Jailbreaks (`MEDIUM_AND_ABOVE`), and Malicious URIs.

### Layer 2: Agent Gateway `CONTENT_AUTHZ` Callout (`gateway-egress-ma-authz`)
* Attached directly to `gateway-egress` via `google_network_security_authz_policy.model_armor` (`policy_profile = "CONTENT_AUTHZ"`).
* Streams outbound MCP tool call bodies through **`agw-request-template`** and inbound MCP tool responses through **`agw-response-template`**.
* **Prompt Injection Short-Circuit**: When `pi_and_jailbreak_filter_settings` triggers on a request, the gateway aborts the upstream connection and returns `HTTP 403` (mapped with custom safety error code `799`: `"Your request was blocked by our content filter. Please rephrase and try again."`). `RootAgent.run_agent()` catches `HTTPError` codes `(403, 798, 799)` without retrying and surfaces a structured `Content Safety Intervention` message.
* **Inline Cloud DLP De-identification (`sdp_settings.advanced_config`)**:
  1. **`agw-ssn-inspect-template`** scans JSON-RPC arguments at `min_likelihood = "POSSIBLE"` for `US_SOCIAL_SECURITY_NUMBER`, `CREDIT_CARD_NUMBER`, `PHONE_NUMBER`, and `EMAIL_ADDRESS`.
  2. **`agw-ssn-redaction-template`** applies `replace_with_info_type_config = true`, mutating the in-flight HTTP payload so `"555-01-9999"` becomes `"[US_SOCIAL_SECURITY_NUMBER]"` **before** the packet exits the Agent Gateway toward Cloud Run.
