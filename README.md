# SaaS Token Mediator for WSO2 Identity Server

## Executive Summary

This project implements a **Secure Token Mediation Service** that acts as an architectural bridge between an **Enterprise Identity Provider (WSO2 IS)** and external **SaaS Providers**. It enables AI Agents to perform administrative or user-level actions on SaaS platforms (e.g., Salesforce, Zoom) while maintaining strict identity governance and auditability.

This reference implementation utilizes the **Model Context Protocol (MCP)** to expose SaaS capabilities as standardized tools, secured by **OAuth 2.0 On-Behalf-Of (OBO)** flows.

## Architectural Design

The system functions in two distinct phases: **Identity Chaining** (User Context Establishment) and **Agent Execution** (Delegated Action).

### Identity Chaining (Linking Phase)

Before an agent can act, the human user must authorize the Mediator to act on their behalf. This phase binds the user's immutable **Enterprise UUID** to a **SaaS Refresh Token**.

1. **Discovery:** The user authenticates with the Enterprise IdP (WSO2 IS) via OIDC. The Mediator extracts the `sub` claim (UUID).
2. **Delegation:** The user is redirected to the SaaS Provider to authorize the Mediator application.
3. **Binding:** The Mediator receives the SaaS Refresh Token and encrypts it (AES-128), storing it keyed by the Enterprise UUID.

### Agent Execution (Runtime Phase)

The AI Agent requests access to SaaS data.

1. **Authentication:** The Agent authenticates with WSO2 IS using Client Credentials to obtain an `agent_token`.
2. **Delegation (OBO):** The Agent exchanges the `agent_token` for an **OBO Token** representing the target user.
3. **Invocation:** The Agent calls the MCP Tool, passing the OBO Token.
4. **Mediation:** The MCP Server validates the OBO Token, extracts the UUID, retrieves the decrypted SaaS token, and proxies the request to the SaaS API.

### Sequence Diagram

```mermaid
%%{init: { 'theme': 'neutral' } }%%
sequenceDiagram
    autonumber
    participant User
    participant Agent
    participant EntIdP as Enterprise IdP (WSO2 IS)
    participant Mediator as SaaS Mediator (MCP)
    participant Vault as Encrypted Store
    participant SaaS as SaaS Provider

    Note over User, Vault: Phase 1: Identity Chaining
    User->>Mediator: GET /link (Initiate PKCE)
    Mediator->>EntIdP: Authorize Request (Scope: openid)
    EntIdP-->>Mediator: Auth Code
    Mediator->>EntIdP: Token Request (PKCE Verifier)
    EntIdP-->>Mediator: ID Token (sub: UUID)
    Mediator->>SaaS: Authorize Request (State: UUID)
    SaaS-->>Mediator: Auth Code
    Mediator->>SaaS: Token Request
    SaaS-->>Mediator: Refresh Token + Access Token
    Mediator->>Vault: Encrypt & Store {UUID : Refresh_Token}

    Note over Agent, SaaS: Phase 2: Agent Runtime
    Agent->>EntIdP: Token Request (Client Credentials)
    EntIdP-->>Agent: Agent Token
    Agent->>EntIdP: Token Request (Grant: urn:ietf:params:oauth:grant-type:token-exchange)
    Note right of Agent: Includes actor_token & subject_token
    EntIdP-->>Agent: OBO Token (sub: UUID, azp: AgentID)
    Agent->>Mediator: MCP Tool Call (Bearer OBO Token)
    Mediator->>EntIdP: Validate OBO Token (JWKS)
    Mediator->>Vault: Decrypt Token for UUID
    alt Token Expired
        Mediator->>SaaS: Refresh Access Token
        SaaS-->>Mediator: New Access Token
    end
    Mediator->>SaaS: SCIM / API Request
    SaaS-->>Mediator: JSON Response
    Mediator-->>Agent: Tool Result
```

## Implementation Guide

### Prerequisites

* **Python 3.10+** environment.
* **WSO2 Identity Server 7.2.0** (Enterprise IdP) running on `https://localhost:9443`.
* **Secondary WSO2 IS** (simulating SaaS Provider) running on `https://localhost:9444`.
* **SSL Configuration:** Self-signed certificates are handled via runtime patching for development purposes. Production deployments must use valid CA-signed certificates.

### Installation

1. **Clone the Repository:**
```bash
git clone git@github.com:vfraga/wso2-sample-ai-saas-mediator.git
cd wso2-sample-ai-saas-mediator
```


2. **Initialize Environment:**
Execute the installation script to setup dependencies and initialize the encrypted vault.
```bash
chmod +x install.sh
./install.sh
```


*This script generates a unique `vault.key` and initializes the SQLite database schema.*

### Configuration

Create a `.env` file in the project root. Refer to `settings.py` for parameter definitions.

| Variable          | Description                   | Source                        |
|-------------------|-------------------------------|-------------------------------|
| `ENT_BASE_URL`    | Enterprise IdP URL            | WSO2 IS #1                    |
| `AGENT_ID`        | Agent's Unique Identifier     | WSO2 IS #1 (Agent Management) |
| `AGENT_SECRET`    | Agent's Secret Credential     | WSO2 IS #1 (Agent Management) |
| `AGENT_CLIENT_ID` | OAuth Client ID for Agent OBO | WSO2 IS #1 (Application)      |
| `MCP_CLIENT_ID`   | OAuth Client ID for Mediator  | WSO2 IS #1 (Application)      |
| `SAAS_BASE_URL`   | SaaS Provider URL             | WSO2 IS #2                    |
| `SAAS_CLIENT_ID`  | OAuth Client ID for SaaS App  | WSO2 IS #2 (Application)      |

### Running the Service

The solution is composed of two independent processes:

1. **Mediator Service:**
Starts the FastAPI/MCP server on port 8000.
```bash
uvicorn server:app --port 8000 --reload
```

2. **AI Agent Client:**
Initiates the agent runtime to authenticate and invoke tools.
```bash
python agent.py
```

## Key Components & References

### SaaS Mediator (`server.py`)

This is the core component implementing the **MCP Server** specification.

* **Authentication:** Validates incoming WSO2 tokens using `JWTValidator` against the Enterprise IdP's JWKS endpoint.
* **Tool Exposure:** Exposes the `list_saas_users` tool via Server-Sent Events (SSE).
* **Security:** Implements PKCE for the account linking flow to prevent code injection attacks.

### AI Agent (`agent.py`)

Demonstrates the client-side implementation of the **OBO Flow**.

* **Agent Authentication:** Uses the `asgardeo-ai` SDK to authenticate the agent using Client Credentials.
* **Delegation:** Performs the manual token exchange to obtain the OBO token, explicitly passing the `actor_token` to WSO2 IS.
* **MCP Client:** Connects to the Mediator securely using the OBO token as the Bearer credential.

### Secure Vault (`vault.py`)

Handles the encryption at rest for SaaS tokens.

* **Encryption:** Uses `cryptography.fernet` (AES-128 in CBC mode with PKCS7 padding) to encrypt refresh tokens before writing to disk.
* **Isolation:** Ensures that the mapping logic (`UUID` -> `Token`) is completely opaque to the calling Agent.

## Security Best Practices for Production

1. **SSL/TLS:** The provided code includes `verify=False` for local development convenience. In production, this **MUST** be removed, and valid certificates must be configured in the host environment.
2. **Secret Management:** Replace the file-based `vault.key` with a hardware security module (HSM) or a cloud secret manager (e.g., AWS KMS, Azure Key Vault).
3. **Token Rotation:** Configure WSO2 IS to issue short-lived OBO tokens. The Mediator automatically handles the rotation of the long-lived SaaS Refresh Tokens upon usage.
4. **Least Privilege:** Ensure the Agent's Role in WSO2 IS is scoped strictly to the resources it requires. Avoid granting blanket administrative privileges.

## References

* [Agent Authentication & Delegation](https://is.docs.wso2.com/en/7.2.0/guides/agentic-ai/ai-agents/agent-authentication/)
* [Registering AI Agents](https://is.docs.wso2.com/en/7.2.0/guides/agentic-ai/ai-agents/register-and-manage-agents/)
* [Securing MCP Servers](https://is.docs.wso2.com/en/7.2.0/guides/agentic-ai/mcp/mcp-server-authorization/)
* [Python Agent Quickstart](https://wso2.com/asgardeo/docs/quick-starts/agent-auth-py/)