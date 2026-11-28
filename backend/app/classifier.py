"""Deterministic Agent vs. Non-Agent AI vs. Non-AI Service classifier."""

from __future__ import annotations

import ast
from typing import Any

CLASSIFIER_VERSION = "3"
LLM_IMPORTS = {"groq", "openai", "anthropic", "google.genai", "google.generativeai", "litellm"}
AGENT_FRAMEWORKS = {"langgraph", "crewai", "autogen", "pydantic_ai", "strands"}
LLM_CALL_SUFFIXES = (".completions.create", ".responses.create", ".messages.create", ".converse",
                     ".converse_stream", ".invoke_model", ".invoke_model_with_response_stream", ".generate_content")
LLM_CALL_NAMES = {"litellm.completion", "litellm.acompletion"}
# MCP ClientSession methods that list or execute tools on a server.
MCP_TOOL_METHODS = (".call_tool", ".list_tools")


def _is_llm_call(call_name: str) -> bool:
    return call_name.endswith(LLM_CALL_SUFFIXES) or call_name in LLM_CALL_NAMES


def _local_callee(call_name: str) -> str | None:
    """Name of a module function or own method being called (`helper()`, `self.helper()`)."""
    parts = call_name.split(".")
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2 and parts[0] in ("self", "cls"):
        return parts[1]
    return None


def _model_wrappers(tree: ast.AST) -> set[str]:
    """Functions in this file that reach a model call directly or through other local helpers."""
    functions: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
    calls = {
        name: {_attr_chain(call.func) for node in nodes for call in ast.walk(node) if isinstance(call, ast.Call)}
        for name, nodes in functions.items()
    }
    wrappers: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, called in calls.items():
            if name not in wrappers and any(_is_llm_call(c) or _local_callee(c) in wrappers for c in called):
                wrappers.add(name)
                changed = True
    return wrappers


def inspect_python_source_ast(source_code: str) -> dict[str, Any]:
    """Statically inspect Python handler source code via AST for LLM and agentic patterns."""
    signals = {
        "has_llm_sdk": False,
        "llm_imports": [],
        "has_agent_framework": False,
        "agent_frameworks": [],
        "has_tool_definitions": False,
        "has_agent_loop_ast": False,
        "aws_clients_used": [],
        "model_helpers_in_loop": [],
        "has_mcp_tool_calls": False,
        "parse_error": None,
    }
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        signals["parse_error"] = f"Invalid Python at line {exc.lineno}"
        return signals

    imported_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_names.add(node.module)
            imported_names.update(f"{node.module}.{alias.name}" for alias in node.names)

    llm_hits = sorted(module for module in LLM_IMPORTS
                      if any(name == module or name.startswith(module + ".") for name in imported_names))
    fw_hits = sorted({name.split(".")[0] for name in imported_names} & AGENT_FRAMEWORKS)
    signals["llm_imports"] = llm_hits
    signals["agent_frameworks"] = fw_hits
    signals["has_agent_framework"] = bool(fw_hits)

    # Check tool schemas & boto3 client names
    aws_clients: set[str] = set()
    has_llm_call_inside_loop = False
    has_tools_kwarg = False
    has_mcp_tool_calls = False
    wrappers = _model_wrappers(tree)
    helpers_in_loop: set[str] = set()

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.loop_depth = 0

        def visit_While(self, node: ast.While) -> None:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1

        def visit_For(self, node: ast.For) -> None:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1

        visit_AsyncFor = visit_For

        def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            outer_depth, self.loop_depth = self.loop_depth, 0
            self.generic_visit(node)
            self.loop_depth = outer_depth

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node: ast.Call) -> None:
            nonlocal has_llm_call_inside_loop, has_tools_kwarg, has_mcp_tool_calls
            call_name = _attr_chain(node.func)
            callee = _local_callee(call_name)
            if callee in wrappers and self.loop_depth > 0:
                # A loop that calls a helper which reaches the model is still an iterative model loop.
                has_llm_call_inside_loop = True
                helpers_in_loop.add(callee)
            if call_name.endswith(MCP_TOOL_METHODS):
                has_mcp_tool_calls = True
                has_tools_kwarg = True
            # Detect boto3.client("s3") / session.client("secretsmanager")
            if call_name.endswith(".client") and node.args and isinstance(node.args[0], ast.Constant):
                if isinstance(node.args[0].value, str):
                    aws_clients.add(node.args[0].value)
                    if node.args[0].value in ("bedrock", "bedrock-runtime", "bedrock-agent-runtime"):
                        llm_hits.append("aws-bedrock")

            # Detect LLM completion / invoke calls
            if _is_llm_call(call_name):
                if self.loop_depth > 0:
                    has_llm_call_inside_loop = True
                for kw in node.keywords:
                    if kw.arg in ("tools", "toolConfig", "functions"):
                        has_tools_kwarg = True
            self.generic_visit(node)

        def visit_Name(self, node: ast.Name) -> None:
            if node.id in ("TOOLS", "tool_calls", "TOOL_SCHEMAS"):
                nonlocal has_tools_kwarg
                has_tools_kwarg = True
            self.generic_visit(node)

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if node.attr == "tool_calls":
                nonlocal has_tools_kwarg
                has_tools_kwarg = True
            self.generic_visit(node)

    _Visitor().visit(tree)

    signals["has_llm_sdk"] = bool(llm_hits)
    signals["llm_imports"] = sorted(set(llm_hits))
    signals["has_tool_definitions"] = has_tools_kwarg
    signals["has_agent_loop_ast"] = has_llm_call_inside_loop
    signals["aws_clients_used"] = sorted(aws_clients)
    signals["model_helpers_in_loop"] = sorted(helpers_in_loop)
    signals["has_mcp_tool_calls"] = has_mcp_tool_calls
    return signals


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def classify_component(
    signals: dict[str, Any],
    otel_tool_span_count: int = 0,
    bedrock_agent_present: bool = False,
) -> tuple[str, float, list[str]]:
    """Classify a workload deterministically into AI_AGENT, NON_AGENT_AI, or NON_AI_SERVICE."""
    evidence: list[str] = []
    has_llm = bool(signals.get("has_llm_sdk")) or bool(signals.get("has_bedrock_model_env"))
    has_loop = bool(signals.get("has_agent_loop_ast"))
    has_tools = bool(signals.get("has_tool_definitions"))
    has_fw = bool(signals.get("has_agent_framework"))

    if has_llm:
        evidence.append(f"LLM SDK detected ({', '.join(signals.get('llm_imports', []) or ['config'])})")
    if has_fw:
        evidence.append(f"Agent framework imported ({', '.join(signals.get('agent_frameworks', []))})")
    if has_loop:
        helpers = signals.get("model_helpers_in_loop") or []
        evidence.append("Iterative LLM call inside loop AST"
                        + (f" (through helper {', '.join(helpers)})" if helpers else ""))
    if has_tools:
        evidence.append("Tool schema / tool_calls dispatch present"
                        + (" (MCP call_tool/list_tools)" if signals.get("has_mcp_tool_calls") else ""))
    if otel_tool_span_count > 0:
        evidence.append(f"Runtime OTel tool spans observed ({otel_tool_span_count})")
    if bedrock_agent_present:
        evidence.append("AWS Bedrock Agent resource registered")

    # Decision rules
    if bedrock_agent_present or has_fw or (has_llm and has_loop and has_tools) or otel_tool_span_count > 0:
        conf = 0.96 if (has_loop and has_tools) or bedrock_agent_present else 0.90
        return "AI_AGENT", conf, evidence

    if has_llm:
        evidence.append("Model integration without evidence of a tool-calling loop")
        return "NON_AGENT_AI", 0.92, evidence

    if signals.get("source_inspection") not in (None, "complete"):
        evidence.append("Source evidence is incomplete or unavailable")
        return "NON_AI_SERVICE", 0.40, evidence

    evidence.append("No LLM SDK, agent framework, or model invocation signals")
    return "NON_AI_SERVICE", 0.95, evidence
