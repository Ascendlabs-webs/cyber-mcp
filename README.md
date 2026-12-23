# Cybersecurity Information MCP Server

A Python-based **Model Context Protocol (MCP)** server built with the official MCP Python SDK (`FastMCP`) for basic cybersecurity triage—allowing MCP-compatible AI clients to look up live DNS records for a domain and classify/reverse-resolve IP addresses in a standardized, read-only way.

---

## Selected Use Case & Purpose

### Problem Statement
During routine cybersecurity triage, incident response, or suspicious-email review, analysts frequently need quick, factual answers to two foundational questions:
1. **Domain reconnaissance:** Does this domain exist, what IP addresses and name servers host it, does it have mail servers (`MX`), and does it publish email-security policies like SPF (`TXT`)?
2. **IP triage:** Is this IP address from a public internet host or an internal private/loopback network, and what hostname does reverse DNS (`PTR`) associate with it?

Normally, an LLM cannot perform live DNS or network lookups on its own, and building custom glue code for every AI application duplicates effort.

### Why MCP Fits This Solution
By exposing `get_domain_info` and `get_ip_info` as standardized **MCP tools**, any MCP-compatible host (such as MCP Inspector, Claude Desktop, Cursor, or VS Code) can automatically discover the tools, understand their input schemas, invoke them safely with validated inputs, and receive structured JSON output—without custom per-app integration code or third-party API keys.

---

## Project Structure

```text
cybersecurity-mcp/
├── server.py          # MCP server implementing get_domain_info and get_ip_info
├── requirements.txt   # Python dependencies
├── README.md          # Setup, documentation, architecture, and fundamentals
├── .gitignore         # Ignored Python/venv/OS files
└── screenshots/       # Genuine MCP Inspector screenshots of discovery & execution
```

---

## Task 1 – MCP Fundamentals

### 1. What is MCP and why is it useful?
The **Model Context Protocol (MCP)** is an open standard introduced to connect AI applications (LLMs) to external data sources, local systems, and tools through a single, consistent protocol.

It is useful because it solves the **$M \times N$ integration problem**: instead of writing separate custom connectors for every combination of AI app ($M$) and external tool or data source ($N$), developers build one MCP server for a capability and any MCP-compatible host can immediately use it.

### 2. What are Host, Client, and Server?
- **Host:** The user-facing AI application (for example, Claude Desktop, an IDE like Cursor/VS Code, or MCP Inspector) that manages the user session, coordinates the LLM, and enforces security/permission boundaries.
- **Client:** A protocol component running *inside* the Host that maintains a dedicated 1:1 connection with a single MCP Server, handling capability negotiation, tool discovery, and JSON-RPC messaging.
- **Server:** A lightweight program (like `server.py` in this project) that exposes specific capabilities—Tools, Resources, and/or Prompts—over the MCP protocol.

### 3. What are MCP Tools, Resources, and Prompts?
- **Tools (Model-controlled):** Executable functions that a server exposes so an AI model can take actions or fetch live computed data (e.g., `get_domain_info`, `get_ip_info`). Each tool defines a name, description, and JSON Schema for its arguments.
- **Resources (Application-controlled):** Read-only, URI-addressable data sources (like files, logs, or configuration records) that a host application can read and attach as context for the LLM.
- **Prompts (User-controlled):** Reusable, server-defined prompt templates (often surfaced as slash commands or menu options) that help users structure common workflows consistently.

### 4. How does an MCP client communicate with an MCP server?
MCP uses **JSON-RPC 2.0** messages exchanged over a **transport layer**:
- **stdio (Standard Input/Output):** Used for local servers (including this project). The client launches the server as a local subprocess and exchanges newline-delimited JSON-RPC messages over `stdin` and `stdout` (while logs go to `stderr`).
- **Streamable HTTP:** Used for remote or networked servers, sending JSON-RPC requests over HTTP `POST` with optional Server-Sent Events (SSE) for streaming responses.

Every session begins with an initialization handshake (`initialize` / `initialized`) to negotiate protocol versions and capabilities, followed by discovery (`tools/list`) and execution (`tools/call`).

### 5. What is the difference between traditional API integration and MCP?

| Aspect | Traditional API Integration | Model Context Protocol (MCP) |
|---|---|---|
| **Standardization** | Every API has its own endpoints, auth flow, and payload format. | Uniform JSON-RPC 2.0 protocol for all servers. |
| **Discovery** | Developers manually read docs and hardcode schemas for the LLM. | Clients dynamically discover tools and input schemas at runtime via `tools/list`. |
| **Reusability** | Custom glue code is needed per AI app ($M \times N$ effort). | Build one MCP server and reuse it across any MCP-compatible host ($M + N$ effort). |
| **LLM Ergonomics** | Designed for general software; requires extra prompt/wrapper engineering. | Built specifically for LLM context, tool calling, and structured outputs. |

---

## Task 2 – Environment Setup

### Prerequisites
- **Python 3.11+**
- **Node.js & `npx`** (required to run the official MCP Inspector web UI)

### Installation Steps

1. **Clone or open the project folder:**
   ```bash
   cd cybersecurity-mcp
   ```

2. **Create and activate a Python virtual environment:**
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .venv\Scripts\Activate.ps1
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

### Dependencies (`requirements.txt`)
| Package | Version Constraint | Purpose |
|---|---|---|
| `mcp[cli]` | `>=1.2.0,<2.0.0` | Official MCP Python SDK (`FastMCP`) and `mcp` CLI (`mcp dev`, `mcp run`). Pinned to `<2.0.0` because SDK v2 renamed `FastMCP` to `MCPServer`. |
| `dnspython` | `>=2.6.0` | Pure-Python DNS toolkit used by `get_domain_info` to query `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CNAME` records. |

Python standard library modules (`ipaddress`, `socket`, `re`) are used for IP validation, classification, and reverse DNS lookups—requiring no extra packages.

---

## Task 3 – Implemented MCP Tools Documentation

This server implements **exactly two** MCP tools using `FastMCP`.

### 1. `get_domain_info`
- **Description:** Retrieves basic DNS information (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`) for a given domain name and returns a concise summary.
- **Input Parameter:**
  - `domain` (`string`, required): Plain domain name without protocol or path (e.g., `"example.com"`).
- **Validation & Error Handling:**
  - Rejects empty strings, URLs containing `http://` or `/`, spaces, raw IP addresses (directing the caller to `get_ip_info`), and malformed domain strings.
  - Handles `NXDOMAIN` (non-existent domain), `NoAnswer`, `NoNameservers`, and DNS timeouts gracefully without crashing the server.
- **Example Input:**
  ```json
  { "domain": "example.com" }
  ```
- **Example Output:**
  ```json
  {
    "status": "success",
    "domain": "example.com",
    "records": {
      "A": ["104.20.23.154", "172.66.147.243"],
      "AAAA": ["2606:4700:10::6814:179a", "2606:4700:10::ac42:93f3"],
      "MX": ["0 ."],
      "NS": ["elliott.ns.cloudflare.com.", "hera.ns.cloudflare.com."],
      "TXT": ["\"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9\"", "\"v=spf1 -all\""],
      "CNAME": []
    },
    "summary": {
      "total_records_found": 9,
      "ipv4_count": 2,
      "ipv6_count": 2,
      "has_mail_servers": false,
      "has_spf_txt_record": true
    }
  }
  ```

### 2. `get_ip_info`
- **Description:** Validates an IPv4 or IPv6 address, classifies its network scope (public, private, loopback, link-local, multicast, reserved, unspecified), and performs a reverse DNS (`PTR`) lookup where available.
- **Input Parameter:**
  - `ip_address` (`string`, required): Valid IPv4 or IPv6 address (e.g., `"8.8.8.8"` or `"2001:4860:4860::8888"`).
- **Validation & Error Handling:**
  - Rejects empty inputs and malformed IP strings via Python's `ipaddress.ip_address()`.
  - Gracefully handles missing PTR records (`no_ptr_record_found`) and socket lookup errors.
- **Example Input:**
  ```json
  { "ip_address": "8.8.8.8" }
  ```
- **Example Output:**
  ```json
  {
    "status": "success",
    "ip_address": "8.8.8.8",
    "version": "IPv4",
    "classification": "Public (Global)",
    "flags": {
      "is_global": true,
      "is_private": false,
      "is_loopback": false,
      "is_link_local": false,
      "is_multicast": false,
      "is_reserved": false,
      "is_unspecified": false
    },
    "reverse_dns": {
      "status": "resolved",
      "hostname": "dns.google",
      "aliases": []
    }
  }
  ```

---

## Task 4 – Client Integration, Testing & Screenshots

### Running with MCP Inspector

With your virtual environment activated inside `cybersecurity-mcp/`, launch the server in the official MCP Inspector using either command:

**Option A (Official MCP CLI):**
```bash
mcp dev server.py
```

**Option B (Direct `npx` command — useful if `mcp dev` has environment isolation issues):**
```bash
npx @modelcontextprotocol/inspector python server.py
```
*(Use `python3` on macOS/Linux if `python` is not mapped to Python 3.)*

Open the local URL printed in the terminal (typically `http://localhost:6274` or `http://127.0.0.1:6274`).

### Verification & Screenshot Checklist

1. **Connect:** Click **Connect** in MCP Inspector (transport: `STDIO`).
2. **Verify Tool Discovery:** Open the **Tools** tab and click **List Tools**. Confirm that exactly two tools appear: `get_domain_info` and `get_ip_info`.
   - Save screenshot as `screenshots/01_tool_discovery.png`.
3. **Test `get_domain_info`:**
   - Valid domain: `example.com` (and try `github.com` or `google.com`).
   - Invalid input: `https://example.com` or `8.8.8.8`.
   - Save screenshot as `screenshots/02_get_domain_info.png`.
4. **Test `get_ip_info`:**
   - Public IPv4: `8.8.8.8` (shows `Public (Global)` and reverse DNS `dns.google`).
   - Private IPv4: `192.168.1.1` (shows `Private (Internal / Non-Routable)`).
   - IPv6: `2001:4860:4860::8888`.
   - Invalid input: `999.999.999.999`.
   - Save screenshot as `screenshots/03_get_ip_info.png`.
5. **Test Error Handling:**
   - Capture an invalid-input response (e.g., `999.999.999.999` or `https://example.com`) showing graceful JSON error output.
   - Save screenshot as `screenshots/04_error_handling.png`.

### Screenshots
> Add your genuine screenshots to `screenshots/` after running MCP Inspector locally, then commit them to GitHub:
> - `screenshots/01_tool_discovery.png`
> - `screenshots/02_get_domain_info.png`
> - `screenshots/03_get_ip_info.png`
> - `screenshots/04_error_handling.png`

---

## Task 5 – Understanding MCP Communication

### Architecture Diagram

```mermaid
flowchart LR
    Host["MCP Host<br/>(MCP Inspector / AI App)"] --> Client["MCP Client<br/>(Protocol Session)"]
    Client -- "JSON-RPC 2.0 over stdio<br/>(initialize, tools/list, tools/call)" --> Server["MCP Server<br/>(server.py / FastMCP)"]
    Server --> Tool1["Tool 1:<br/>get_domain_info<br/>(dnspython DNS lookup)"]
    Server --> Tool2["Tool 2:<br/>get_ip_info<br/>(ipaddress + socket rDNS)"]
```

**Linear Flow:**
`Host → Client → Server → Tools`

### Step-by-Step Execution Process

1. **How the client connects to the server:**
   The Host launches `server.py` as a subprocess using the `stdio` transport. The MCP Client sends a JSON-RPC `initialize` request specifying its supported protocol version and capabilities. The Server replies with its name (`Cybersecurity Information MCP Server`), protocol version, and server capabilities (indicating it supports `tools`). The Client then sends an `initialized` notification to complete the handshake.

2. **How available tools are discovered:**
   The Client sends a `tools/list` JSON-RPC request. `FastMCP` automatically inspects every `@mcp.tool()`-decorated Python function, converts its docstring and type hints into a JSON Schema (`inputSchema`), and returns the list of both tools (`get_domain_info` and `get_ip_info`).

3. **How a tool is selected and executed:**
   In an AI Host, the LLM reads the discovered tool names, descriptions, and schemas, decides which tool matches the user's request, and generates arguments (or in MCP Inspector, the user selects the tool and fills out the generated form). The Client sends a `tools/call` JSON-RPC request containing the tool `name` and `arguments` object.

4. **How the server processes the request:**
   `FastMCP` validates the incoming arguments against the tool's schema, invokes the matching Python function (`get_domain_info` or `get_ip_info`), runs our custom input validation, performs the DNS or IP/reverse-DNS lookup, and catches any errors so the server returns a clean dictionary instead of crashing.

5. **How the server returns the result:**
   `FastMCP` serializes the returned dictionary into an MCP `CallToolResult` JSON-RPC response and writes it to `stdout`. The Client reads the response, delivers it back to the Host (either rendering it in MCP Inspector or feeding it into the LLM's context to answer the user).

---

## Errors & Blockers Encountered During Implementation

1. **Official MCP Python SDK v2 renamed `FastMCP` to `MCPServer`:**
   Installing unpinned `mcp` currently resolves to SDK v2.x, where `from mcp.server.fastmcp import FastMCP` raises `ModuleNotFoundError`. Pinning `mcp[cli]>=1.2.0,<2.0.0` in `requirements.txt` keeps the official SDK on the v1.x line where `FastMCP` is built in.
2. **Standard output (`stdout`) reserved for JSON-RPC:**
   With `stdio` transport, calling `print()` inside `server.py` corrupts the JSON-RPC stream and causes the client connection to fail. All tool results are returned cleanly from functions without printing to `stdout`.
3. **Null MX records (`0 .`) on domains like `example.com`:**
   According to RFC 7505, an MX record of `0 .` indicates that a domain explicitly does *not* accept email. `get_domain_info` checks for this value so `has_mail_servers` accurately reports `false` for `example.com`.

---

## Reference
- Official Model Context Protocol Documentation: https://modelcontextprotocol.io/
- Official MCP Python SDK: https://github.com/modelcontextprotocol/python-sdk
