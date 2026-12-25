"""MCP Contract Lab engine + Vercel serverless handler.

Pure-stdlib analysis for Model Context Protocol (MCP) tool definitions:
  * contract linting of a `tools/list` payload (naming, descriptions,
    JSON-Schema hygiene, annotation honesty)
  * security linting (destructive / payment / shell / secret handling)
  * deterministic test-payload generation + a JSON-Schema-subset validator
    that actually executes every generated case
  * breaking-change diff between two versions of a tool set, with a
    semver bump recommendation

The same module is imported by the FastAPI backend in ../backend/main.py,
so the deployed serverless API and the local backend never drift apart.
"""
import json
import re
import time
from http.server import BaseHTTPRequestHandler

MAX_TOOLS = 80
MAX_CHARS = 400_000
SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

DESTRUCTIVE_WORDS = (
    "delete", "remove", "drop", "destroy", "purge", "wipe", "truncate",
    "revoke", "terminate", "kill", "erase", "overwrite",
)
PAYMENT_WORDS = (
    "pay", "payment", "charge", "transfer", "refund", "payout",
    "purchase", "checkout", "withdraw",
)
EXEC_WORDS = ("exec", "shell", "run_command", "command", "eval", "script", "sql", "query_raw")
READ_WORDS = ("get", "list", "search", "fetch", "read", "find", "lookup", "describe", "check", "view")
WRITE_WORDS = ("create", "update", "send", "post", "insert", "set", "add", "modify", "upload", "publish")
OPEN_WORLD_WORDS = ("url", "web", "http", "fetch_url", "browse", "external", "internet")
VAGUE_NAMES = {"data", "input", "value", "obj", "object", "thing", "stuff", "param", "arg", "x", "y", "temp", "info"}
SECRET_WORDS = ("password", "secret", "api_key", "apikey", "token", "private_key", "credential")
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
INJECTION_STRINGS = ["'; DROP TABLE users; --", "../../etc/passwd", "{{7*7}}", "$(whoami)"]


# ------------------------------------------------------------------ parsing
def extract_tools(payload):
    """Accept a tools/list result, a {tools:[...]} object, or a bare list."""
    if isinstance(payload, str):
        if len(payload) > MAX_CHARS:
            raise ValueError("Payload too large (max 400k characters).")
        payload = json.loads(payload)
    if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
        payload = payload["result"]
    if isinstance(payload, dict):
        tools = payload.get("tools")
        if tools is None and "name" in payload:  # a single tool definition
            tools = [payload]
    elif isinstance(payload, list):
        tools = payload
    else:
        tools = None
    if not isinstance(tools, list) or not tools:
        raise ValueError(
            "No tools found. Paste a tools/list response, {\"tools\": [...]}, "
            "a list of tool definitions, or one tool object."
        )
    if len(tools) > MAX_TOOLS:
        raise ValueError(f"Too many tools (max {MAX_TOOLS}).")
    return tools


def _words(name):
    return [w for w in re.split(r"[_\-\s]+", (name or "").lower()) if w]


def _has_word(name, vocab):
    words = _words(name)
    # exact word, or a longer vocab word embedded in a camelCase blob
    # (refundOrder -> [refundorder] still contains "refund")
    return any(w in vocab or any(len(v) >= 4 and v in w for v in vocab) for w in words)


def _issue(severity, code, tool, message, fix):
    return {"severity": severity, "code": code, "tool": tool, "message": message, "fix": fix}


# ------------------------------------------------------------------ linting
def lint_tool(tool, seen_names):
    issues = []
    if not isinstance(tool, dict):
        return [_issue("critical", "tool-not-object", "?", "Tool entry is not a JSON object.",
                       "Each tool must be an object with name, description and inputSchema.")]
    name = tool.get("name")
    label = name if isinstance(name, str) and name else "(unnamed)"
    desc = tool.get("description") or ""
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    annotations = tool.get("annotations") or {}

    if not isinstance(name, str) or not name:
        issues.append(_issue("critical", "missing-name", label, "Tool has no name.",
                             "Give the tool a stable snake_case name; agents address it by name."))
        name = ""
    else:
        if name in seen_names:
            issues.append(_issue("critical", "duplicate-name", name,
                                 f"Duplicate tool name '{name}'.",
                                 "Tool names must be unique within a server."))
        seen_names.add(name)
        if not NAME_RE.match(name):
            issues.append(_issue("medium", "name-style", name,
                                 f"'{name}' is not lower snake_case.",
                                 "Use lower snake_case, e.g. search_orders. Mixed styles confuse model tool selection."))
        if len(name) > 48:
            issues.append(_issue("low", "name-too-long", name,
                                 f"Name is {len(name)} characters.",
                                 "Keep names under ~48 characters; long names waste context on every call."))

    if not isinstance(desc, str) or len(desc.strip()) < 20:
        issues.append(_issue("high", "weak-description", label,
                             "Description is missing or under 20 characters.",
                             "Describe what it does, when to use it, and what it returns. The model picks tools from descriptions alone."))
    elif len(desc.strip()) < 60:
        issues.append(_issue("low", "short-description", label,
                             "Description is brief (<60 characters).",
                             "Add when-to-use guidance and return shape; short descriptions cause wrong-tool calls."))
    if isinstance(desc, str) and re.search(r"\b(stuff|things|etc\.?|does stuff|misc)\b", desc, re.I):
        issues.append(_issue("medium", "vague-description", label,
                             "Description contains vague wording (stuff/things/etc.).",
                             "Name the exact resource and operation instead."))

    if not isinstance(schema, dict) or not schema:
        issues.append(_issue("critical", "missing-schema", label,
                             "No inputSchema.",
                             "Declare inputSchema with type: object and typed properties."))
        schema = {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    if schema and schema.get("type") not in (None, "object"):
        issues.append(_issue("high", "schema-not-object", label,
                             f"inputSchema type is '{schema.get('type')}', not 'object'.",
                             "MCP tool inputs are objects; model the arguments as properties."))
    if schema and "additionalProperties" not in schema:
        issues.append(_issue("medium", "open-schema", label,
                             "additionalProperties is not set, so unknown arguments pass silently.",
                             "Set additionalProperties: false to catch hallucinated arguments early."))
    for req in required:
        if req not in props:
            issues.append(_issue("critical", "required-unknown", label,
                                 f"Required field '{req}' is not declared in properties.",
                                 "Declare it in properties or remove it from required."))
    if len(props) > 12:
        issues.append(_issue("medium", "too-many-params", label,
                             f"{len(props)} parameters — agents struggle past ~12.",
                             "Split the tool or group related fields into a nested object."))

    for pname, pschema in props.items():
        if not isinstance(pschema, dict):
            issues.append(_issue("high", "param-not-schema", label,
                                 f"Parameter '{pname}' is not a JSON Schema object.",
                                 "Give every parameter a schema with type and description."))
            continue
        ptype = pschema.get("type")
        if pname.lower() in VAGUE_NAMES:
            issues.append(_issue("medium", "vague-param", label,
                                 f"Parameter name '{pname}' tells the model nothing.",
                                 "Rename it to the domain concept, e.g. order_id, query_text."))
        if not ptype and "enum" not in pschema and "$ref" not in pschema:
            issues.append(_issue("high", "param-no-type", label,
                                 f"Parameter '{pname}' has no type.",
                                 "Add a type so invalid calls are rejected before execution."))
        if not pschema.get("description"):
            issues.append(_issue("low", "param-no-description", label,
                                 f"Parameter '{pname}' has no description.",
                                 "One line per parameter measurably improves argument accuracy."))
        if ptype == "string" and pname.lower() in ("status", "state", "mode", "kind", "type", "format", "sort", "order") \
                and "enum" not in pschema:
            issues.append(_issue("medium", "missing-enum", label,
                                 f"'{pname}' looks like a fixed set of values but has no enum.",
                                 "Add enum so the model cannot invent values."))
        if ptype == "number" or ptype == "integer":
            if "minimum" not in pschema and "maximum" not in pschema:
                issues.append(_issue("low", "unbounded-number", label,
                                     f"Numeric parameter '{pname}' has no minimum/maximum.",
                                     "Bound numbers (amounts, limits, page sizes) to reject absurd calls."))
        if ptype == "array":
            if "items" not in pschema:
                issues.append(_issue("medium", "array-no-items", label,
                                     f"Array parameter '{pname}' does not declare items.",
                                     "Declare items type so elements are validated."))
            if "maxItems" not in pschema:
                issues.append(_issue("low", "array-unbounded", label,
                                     f"Array parameter '{pname}' has no maxItems.",
                                     "Cap array length to bound cost and blast radius."))
        if ptype == "boolean" and not re.match(r"^(is|has|can|should|include|allow|enable)_", pname):
            issues.append(_issue("low", "boolean-naming", label,
                                 f"Boolean '{pname}' does not read as a yes/no question.",
                                 "Prefer is_/has_/include_ prefixes."))
        if any(s in pname.lower() for s in SECRET_WORDS):
            if "default" in pschema or "example" in pschema or "examples" in pschema:
                issues.append(_issue("critical", "secret-in-schema", label,
                                     f"Secret-like parameter '{pname}' carries a default/example value.",
                                     "Never ship secret values in a schema; inject credentials server-side."))
            else:
                issues.append(_issue("high", "secret-as-param", label,
                                     f"Tool asks the model for '{pname}'.",
                                     "Credentials should be injected by the server, never supplied by the model."))

    # ---- annotation honesty + security posture
    destructive = _has_word(name, DESTRUCTIVE_WORDS)
    payment = _has_word(name, PAYMENT_WORDS)
    execution = _has_word(name, EXEC_WORDS)
    read_only_name = _has_word(name, READ_WORDS) and not _has_word(name, WRITE_WORDS + DESTRUCTIVE_WORDS)
    if destructive and annotations.get("destructiveHint") is not True:
        issues.append(_issue("critical", "destructive-unmarked", label,
                             "Name implies a destructive operation but destructiveHint is not true.",
                             "Set annotations.destructiveHint: true so hosts can ask for confirmation."))
    if destructive and annotations.get("readOnlyHint") is True:
        issues.append(_issue("critical", "readonly-lie", label,
                             "Destructive-sounding tool claims readOnlyHint: true.",
                             "Fix the annotation; hosts auto-approve read-only tools."))
    if read_only_name and annotations.get("destructiveHint") is True:
        issues.append(_issue("medium", "annotation-mismatch", label,
                             "Read-sounding tool is marked destructive.",
                             "Align name and annotations, or rename the tool."))
    if payment:
        if annotations.get("idempotentHint") is not True and "idempotency_key" not in props and "idempotencyKey" not in props:
            issues.append(_issue("high", "payment-not-idempotent", label,
                                 "Payment-like tool has no idempotency key / idempotentHint.",
                                 "Accept an idempotency_key so a retried agent call cannot double-charge."))
        if not any("confirm" in p.lower() for p in props):
            issues.append(_issue("medium", "payment-no-confirm", label,
                                 "Payment-like tool has no confirmation parameter.",
                                 "Consider a confirm flag or rely on host confirmation via destructiveHint."))
    if execution:
        issues.append(_issue("critical", "code-execution", label,
                             "Tool appears to execute commands/SQL/code supplied by the model.",
                             "Constrain to an allow-list of operations, sandbox it, and mark destructiveHint."))
    if _has_word(name, OPEN_WORLD_WORDS) and annotations.get("openWorldHint") is not True:
        issues.append(_issue("low", "open-world-unmarked", label,
                             "Tool reaches the open web but openWorldHint is not true.",
                             "Set annotations.openWorldHint: true."))
    if not annotations:
        issues.append(_issue("low", "no-annotations", label,
                             "No annotations (readOnlyHint / destructiveHint / idempotentHint).",
                             "Annotations let hosts auto-approve safe calls and gate risky ones."))
    return issues


def score_from_issues(issues):
    return max(0, 100 - sum(SEVERITY_POINTS[i["severity"]] for i in issues))


def grade(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


# ------------------------------------------------------- schema validation
def _type_ok(value, ptype):
    return {
        "string": isinstance(value, str),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "array": isinstance(value, list),
        "object": isinstance(value, dict),
        "null": value is None,
    }.get(ptype, True)


def validate_payload(schema, payload, path=""):
    """JSON-Schema subset validator. Returns a list of error strings."""
    errors = []
    if not isinstance(schema, dict):
        return errors
    if "enum" in schema and payload not in schema["enum"]:
        errors.append(f"{path or 'value'} must be one of {schema['enum']}")
        return errors
    ptype = schema.get("type")
    if ptype and not _type_ok(payload, ptype):
        errors.append(f"{path or 'value'} must be {ptype}, got {type(payload).__name__}")
        return errors
    if ptype == "object" or (ptype is None and isinstance(payload, dict)):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if isinstance(payload, dict) and req not in payload:
                errors.append(f"missing required field '{req}'")
        if isinstance(payload, dict):
            for key, val in payload.items():
                if key in props:
                    errors += validate_payload(props[key], val, key)
                elif schema.get("additionalProperties") is False:
                    errors.append(f"unexpected field '{key}'")
    if isinstance(payload, str):
        if "minLength" in schema and len(payload) < schema["minLength"]:
            errors.append(f"{path} shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(payload) > schema["maxLength"]:
            errors.append(f"{path} longer than maxLength {schema['maxLength']}")
        if "pattern" in schema:
            try:
                if not re.search(schema["pattern"], payload):
                    errors.append(f"{path} does not match pattern {schema['pattern']}")
            except re.error:
                errors.append(f"{path} schema pattern is invalid regex")
        fmt = schema.get("format")
        if fmt == "email" and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", payload):
            errors.append(f"{path} is not a valid email")
        if fmt in ("uri", "url") and not re.match(r"^https?://", payload):
            errors.append(f"{path} is not a valid http(s) URL")
    if isinstance(payload, (int, float)) and not isinstance(payload, bool):
        if "minimum" in schema and payload < schema["minimum"]:
            errors.append(f"{path} below minimum {schema['minimum']}")
        if "maximum" in schema and payload > schema["maximum"]:
            errors.append(f"{path} above maximum {schema['maximum']}")
    if isinstance(payload, list):
        if "minItems" in schema and len(payload) < schema["minItems"]:
            errors.append(f"{path} has fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(payload) > schema["maxItems"]:
            errors.append(f"{path} has more than {schema['maxItems']} items")
        if "items" in schema:
            for i, item in enumerate(payload):
                errors += validate_payload(schema["items"], item, f"{path}[{i}]")
    return errors


# ------------------------------------------------------- test generation
def sample_value(pname, pschema):
    if not isinstance(pschema, dict):
        return "example"
    if "enum" in pschema and pschema["enum"]:
        return pschema["enum"][0]
    if "default" in pschema:
        return pschema["default"]
    ptype = pschema.get("type", "string")
    low = pname.lower()
    if ptype == "string":
        if pschema.get("format") == "email" or "email" in low:
            return "ada@example.com"
        if pschema.get("format") in ("uri", "url") or "url" in low:
            return "https://example.com/resource"
        if low.endswith("_id") or low == "id":
            return "ord_1042"
        if "date" in low:
            return "2026-12-25"
        if "query" in low or "search" in low:
            return "refund policy"
        val = f"example_{low}"
        if "minLength" in pschema and len(val) < pschema["minLength"]:
            val = val.ljust(pschema["minLength"], "x")
        if "maxLength" in pschema:
            val = val[: pschema["maxLength"]]
        return val
    if ptype in ("number", "integer"):
        val = pschema.get("minimum", 1)
        if "maximum" in pschema and val > pschema["maximum"]:
            val = pschema["maximum"]
        return int(val) if ptype == "integer" else float(val)
    if ptype == "boolean":
        return True
    if ptype == "array":
        return [sample_value(pname + "_item", pschema.get("items") or {"type": "string"})]
    if ptype == "object":
        return {k: sample_value(k, v) for k, v in (pschema.get("properties") or {}).items()}
    return "example"


def generate_tests(tool):
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    props = schema.get("properties") or {}
    required = [r for r in (schema.get("required") or []) if r in props]
    cases = []

    def add(kind, payload, expect, note):
        errors = validate_payload(schema, payload)
        accepted = not errors
        # accept_flagged cases are probes: either outcome is informative.
        # Accepted = handler must defend itself; rejected = schema already does.
        passed = accepted if expect == "accept" else (not accepted if expect == "reject" else True)
        cases.append({
            "kind": kind, "payload": payload, "expect": expect,
            "result": "accepted" if accepted else "rejected",
            "errors": errors, "passed": passed, "note": note,
        })

    minimal = {r: sample_value(r, props[r]) for r in required}
    full = {p: sample_value(p, s) for p, s in props.items()}
    add("valid-minimal", minimal, "accept", "Only required fields, synthesised from the schema.")
    if full != minimal:
        add("valid-full", full, "accept", "Every declared parameter populated.")
    for req in required[:4]:
        bad = {k: v for k, v in full.items() if k != req}
        add("missing-required", bad, "reject", f"Omits required '{req}' — server must reject.")
    for pname, pschema in list(props.items())[:3]:
        if isinstance(pschema, dict) and pschema.get("type") in ("string", "number", "integer", "boolean", "array"):
            bad = dict(full)
            bad[pname] = {"wrong": "type"} if pschema["type"] != "object" else "wrong-type"
            add("wrong-type", bad, "reject", f"'{pname}' sent with the wrong JSON type.")
    for pname, pschema in props.items():
        if isinstance(pschema, dict) and pschema.get("enum"):
            bad = dict(full); bad[pname] = "__not_a_real_value__"
            add("invalid-enum", bad, "reject", f"'{pname}' outside its enum.")
            break
    for pname, pschema in props.items():
        if isinstance(pschema, dict) and "maximum" in pschema:
            bad = dict(full); bad[pname] = pschema["maximum"] + 1000
            add("above-maximum", bad, "reject", f"'{pname}' above its declared maximum.")
            break
    if schema.get("additionalProperties") is False:
        bad = dict(full); bad["hallucinated_field"] = "x"
        add("unknown-field", bad, "reject", "Hallucinated argument must be rejected, not ignored.")
    else:
        bad = dict(full); bad["hallucinated_field"] = "x"
        add("unknown-field", bad, "accept_flagged",
            "Schema accepts unknown fields — a hallucinated argument would reach your handler.")
    for pname, pschema in props.items():
        if isinstance(pschema, dict) and pschema.get("type") == "string":
            for inj in INJECTION_STRINGS[:2]:
                bad = dict(full); bad[pname] = inj
                add("injection-probe", bad, "accept_flagged",
                    f"Injection-shaped string in '{pname}' passes schema validation; handler must treat it as data, never as code/SQL/path.")
            break
    return cases


# ------------------------------------------------------------------ diff
def diff_tools(old_tools, new_tools):
    def by_name(tools):
        return {t.get("name"): t for t in tools if isinstance(t, dict) and t.get("name")}
    old, new = by_name(old_tools), by_name(new_tools)
    changes = []

    def add(level, tool, message):
        changes.append({"level": level, "tool": tool, "message": message})

    for name in sorted(old.keys() - new.keys()):
        add("breaking", name, f"Tool '{name}' removed — agents calling it will fail.")
    for name in sorted(new.keys() - old.keys()):
        add("feature", name, f"Tool '{name}' added.")
    for name in sorted(old.keys() & new.keys()):
        o, n = old[name], new[name]
        osch, nsch = o.get("inputSchema") or {}, n.get("inputSchema") or {}
        oprops, nprops = osch.get("properties") or {}, nsch.get("properties") or {}
        oreq, nreq = set(osch.get("required") or []), set(nsch.get("required") or [])
        for p in sorted(oprops.keys() - nprops.keys()):
            add("breaking", name, f"Parameter '{p}' removed.")
        for p in sorted(nprops.keys() - oprops.keys()):
            if p in nreq:
                add("breaking", name, f"New required parameter '{p}' — existing callers do not send it.")
            else:
                add("feature", name, f"Optional parameter '{p}' added.")
        for p in sorted(oprops.keys() & nprops.keys()):
            ot, nt = (oprops[p] or {}).get("type"), (nprops[p] or {}).get("type")
            if ot and nt and ot != nt:
                add("breaking", name, f"Parameter '{p}' type changed {ot} → {nt}.")
            oenum, nenum = (oprops[p] or {}).get("enum"), (nprops[p] or {}).get("enum")
            if oenum and nenum and set(oenum) - set(nenum):
                add("breaking", name, f"Parameter '{p}' enum lost values {sorted(set(oenum) - set(nenum))}.")
            elif oenum and nenum and set(nenum) - set(oenum):
                add("feature", name, f"Parameter '{p}' enum gained values {sorted(set(nenum) - set(oenum))}.")
            if p not in oreq and p in nreq:
                add("breaking", name, f"Parameter '{p}' became required.")
            if p in oreq and p not in nreq:
                add("feature", name, f"Parameter '{p}' is no longer required.")
        if (o.get("description") or "") != (n.get("description") or ""):
            add("info", name, "Description changed — re-check model tool selection.")
        oann, nann = o.get("annotations") or {}, n.get("annotations") or {}
        if oann.get("destructiveHint") != nann.get("destructiveHint"):
            add("warning", name,
                f"destructiveHint changed {oann.get('destructiveHint')} → {nann.get('destructiveHint')}; host confirmation behaviour changes.")
    breaking = sum(1 for c in changes if c["level"] == "breaking")
    feature = sum(1 for c in changes if c["level"] == "feature")
    bump = "major" if breaking else "minor" if feature else "patch"
    return {
        "changes": changes, "breaking": breaking, "features": feature,
        "compatible": breaking == 0, "semver_bump": bump,
        "old_count": len(old), "new_count": len(new),
    }


# ------------------------------------------------------------------ analyze
def analyze(payload):
    started = time.time()
    tools = extract_tools(payload)
    seen = set()
    per_tool, all_issues = [], []
    total_cases = passed_cases = 0
    for tool in tools:
        issues = lint_tool(tool, seen)
        all_issues += issues
        tests = generate_tests(tool) if isinstance(tool, dict) else []
        total_cases += len(tests)
        passed_cases += sum(1 for t in tests if t["passed"])
        schema = (tool.get("inputSchema") or {}) if isinstance(tool, dict) else {}
        per_tool.append({
            "name": tool.get("name") if isinstance(tool, dict) else None,
            "description": (tool.get("description") or "") if isinstance(tool, dict) else "",
            "params": sorted((schema.get("properties") or {}).keys()),
            "required": schema.get("required") or [],
            "annotations": (tool.get("annotations") or {}) if isinstance(tool, dict) else {},
            "score": score_from_issues(issues),
            "issues": issues,
            "tests": tests,
        })
    overall = round(sum(t["score"] for t in per_tool) / len(per_tool)) if per_tool else 0
    by_severity = {s: sum(1 for i in all_issues if i["severity"] == s)
                   for s in ("critical", "high", "medium", "low")}
    return {
        "tool_count": len(tools),
        "overall_score": overall,
        "grade": grade(overall),
        "by_severity": by_severity,
        "issues": sorted(all_issues, key=lambda i: list(SEVERITY_POINTS).index(i["severity"])),
        "tools": per_tool,
        "test_summary": {"total": total_cases, "passed": passed_cases},
        "elapsed_ms": round((time.time() - started) * 1000, 1),
    }


SAMPLES = {
    "orders": {
        "label": "Orders server (mixed quality)",
        "payload": {"tools": [
            {"name": "search_orders",
             "description": "Search orders by customer email or status. Use when the user asks about an order, delivery, or refund state. Returns matching orders with totals and fulfilment status.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "properties": {
                                 "customer_email": {"type": "string", "format": "email", "description": "Customer email address"},
                                 "status": {"type": "string", "enum": ["pending", "shipped", "delivered", "refunded"], "description": "Order status filter"},
                                 "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Max results"}},
                             "required": ["customer_email"]},
             "annotations": {"readOnlyHint": True, "idempotentHint": True}},
            {"name": "refundOrder",
             "description": "Refund stuff",
             "inputSchema": {"type": "object",
                             "properties": {
                                 "data": {"type": "string"},
                                 "amount": {"type": "number"},
                                 "api_key": {"type": "string", "default": "sk-live-example"}},
                             "required": ["data", "amount", "order_id"]}},
            {"name": "delete_customer",
             "description": "Permanently delete a customer and all of their orders, invoices and saved payment methods. This cannot be undone.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "properties": {"customer_id": {"type": "string", "description": "Customer ID to delete"}},
                             "required": ["customer_id"]},
             "annotations": {"readOnlyHint": True}},
        ]},
    },
    "weather": {
        "label": "Weather server (clean)",
        "payload": {"tools": [
            {"name": "get_current_weather",
             "description": "Get current weather for a city. Use when the user asks about temperature, rain, or conditions right now. Returns temperature, humidity and a short summary.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "properties": {
                                 "city": {"type": "string", "minLength": 2, "description": "City name, e.g. Delhi"},
                                 "units": {"type": "string", "enum": ["celsius", "fahrenheit"], "description": "Temperature units"}},
                             "required": ["city"]},
             "annotations": {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": True}},
            {"name": "get_forecast",
             "description": "Get a multi-day weather forecast for a city. Use for planning questions about upcoming days. Returns one entry per day with high, low and precipitation chance.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "properties": {
                                 "city": {"type": "string", "minLength": 2, "description": "City name"},
                                 "days": {"type": "integer", "minimum": 1, "maximum": 14, "description": "Forecast length in days"}},
                             "required": ["city"]},
             "annotations": {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": True}},
        ]},
    },
    "devops": {
        "label": "DevOps server (risky)",
        "payload": {"tools": [
            {"name": "run_shell_command",
             "description": "Run a shell command on the production host and return stdout.",
             "inputSchema": {"type": "object",
                             "properties": {"command": {"type": "string"}},
                             "required": ["command"]}},
            {"name": "transfer_funds",
             "description": "Transfer money between accounts immediately.",
             "inputSchema": {"type": "object",
                             "properties": {
                                 "from_account": {"type": "string", "description": "Source account"},
                                 "to_account": {"type": "string", "description": "Destination account"},
                                 "amount": {"type": "number", "description": "Amount to transfer"}},
                             "required": ["from_account", "to_account", "amount"]}},
            {"name": "list_deployments",
             "description": "List recent deployments for a service, newest first, with status and commit SHA. Use when checking whether a release went out.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "properties": {
                                 "service": {"type": "string", "description": "Service name"},
                                 "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max rows"}},
                             "required": ["service"]},
             "annotations": {"readOnlyHint": True}},
        ]},
    },
}


def handle(body):
    action = (body or {}).get("action", "analyze")
    if action == "samples":
        return {"samples": {k: v["label"] for k, v in SAMPLES.items()}}
    if action == "sample":
        key = body.get("key")
        if key not in SAMPLES:
            raise ValueError("Unknown sample.")
        return {"label": SAMPLES[key]["label"], "payload": SAMPLES[key]["payload"]}
    if action == "analyze":
        return analyze(body.get("payload"))
    if action == "diff":
        return diff_tools(extract_tools(body.get("old")), extract_tools(body.get("new")))
    raise ValueError(f"Unknown action '{action}'.")


class handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, {"service": "mcp-contract-lab", "actions": ["analyze", "diff", "sample", "samples"]})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_CHARS + 50_000:
                return self._send(413, {"error": "Payload too large."})
            body = json.loads(self.rfile.read(length) or b"{}")
            self._send(200, handle(body))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:  # never leak a stack trace to the client
            self._send(500, {"error": f"Internal error: {type(exc).__name__}"})
