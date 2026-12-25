# MCP Contract Lab

**Live:** https://mcp-contract-lab.vercel.app

Lint, test and diff [Model Context Protocol](https://modelcontextprotocol.io) tool contracts before your agents do it in production.

Paste an MCP server's `tools/list` output and get:

- **Contract score (0–100, A–F)** across every tool, with severity-ranked issues and a concrete fix for each one.
- **Security lint** — destructive tools claiming `readOnlyHint`, payment tools with no idempotency key, shell/SQL execution tools, secrets shipped as schema defaults, credentials requested from the model.
- **Schema hygiene** — weak descriptions (the model picks tools from descriptions alone), vague parameter names, missing `enum`s, unbounded numbers/arrays, open schemas that silently accept hallucinated arguments, required fields that were never declared.
- **Generated tests that actually run** — valid payloads synthesised from your schema, plus missing-required, wrong-type, invalid-enum, boundary, hallucinated-field and injection probes, all executed against a JSON-Schema-subset validator. A failing "valid" case means your schema cannot be satisfied as written.
- **Breaking-change diff** between two versions of a tool set: removed tools/parameters, new required parameters, type changes, lost enum values — with a semver bump recommendation.
- **Export** — Markdown or JSON report download, copy-to-clipboard.

Three built-in samples (a mixed-quality orders server, a clean weather server, a risky DevOps server) load in one click. Accepts a JSON-RPC `tools/list` response, `{"tools": [...]}`, a bare list, or a single tool object. Nothing is stored.

## Architecture

```
index.html          Static UI (no build step, mobile-responsive)
api/contract.py     Pure-stdlib engine + Vercel serverless handler
backend/main.py     FastAPI backend importing the same engine
tests/              Engine test suite (pytest, runs in CI)
```

One engine, two runtimes: the FastAPI backend imports `api/contract.py`, so local and deployed behaviour never drift. No external services, no API keys — the analysis is deterministic.

## Run locally

```bash
pip install -r requirements.txt
uvicorn backend.main:app --reload   # http://127.0.0.1:8000
python -m pytest tests -q
```

## API

`POST /api/contract` with one of:

```json
{"action": "analyze", "payload": {"tools": [ ... ]}}
{"action": "diff", "old": {"tools": [ ... ]}, "new": {"tools": [ ... ]}}
{"action": "sample", "key": "orders"}
{"action": "samples"}
```

## Author

Nikhil Kumar Jha — Software Engineer. Backend, full-stack and GenAI: Python, FastAPI, LangGraph, Graph RAG, MCP, AWS.
