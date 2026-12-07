"""Discovery and parsing for agent harness configurations, prompts, tools, and policies."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from yieldpoint.models import (
    ArtifactKind,
    HarnessArtifact,
    HarnessSpec,
    PermissionRule,
    ToolDefinition,
)

_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
    }
)

_INSTRUCTION_FILENAMES: frozenset[str] = frozenset(
    {
        "claude.md",
        "agents.md",
        ".cursorrules",
        "copilot-instructions.md",
        ".clinerules",
        ".windsurfrules",
        "gemini.md",
    }
)

_SYSTEM_PROMPT_FILENAMES: frozenset[str] = frozenset(
    {
        "system_prompt.md",
        "system_prompt.txt",
        "system-prompt.md",
        "system-prompt.txt",
        "system.md",
        "system.txt",
        "prompt.md",
        "prompt.txt",
    }
)

_POLICY_DOC_FILENAMES: frozenset[str] = frozenset(
    {
        "security.md",
        "policy.md",
        "policies.md",
        "guardrails.md",
    }
)

_PERMISSION_FILENAMES: frozenset[str] = frozenset(
    {
        "permissions.json",
        "settings.local.json",
    }
)

_MCP_FILENAMES: frozenset[str] = frozenset(
    {
        ".mcp.json",
        "mcp.json",
    }
)

_TOOL_SCHEMA_FILENAMES: frozenset[str] = frozenset(
    {
        "tools.json",
        "tool_schemas.json",
        "functions.json",
    }
)

_MANIFEST_FILENAMES: frozenset[str] = frozenset({"yieldpoint.json"})

_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".sh", ".py", ".mdc", ""}
)

_CLAUDE_RULE_RE = re.compile(r"^([A-Za-z0-9_.*:-]+)(?:\((.*)\))?$")

_VALID_RISK_LEVELS: frozenset[str] = frozenset({"critical", "high", "medium", "low"})

_CRITICAL_TOOL_KEYWORDS: tuple[str, ...] = (
    "bash",
    "shell",
    "terminal",
    "exec",
    "execute",
    "subprocess",
    "run_command",
    "command",
    "powershell",
    "cmd",
    "eval",
    "code_execution",
    "python_exec",
    "repl",
    "sudo",
    "privilege",
    "secret",
    "credential",
    "keychain",
    "drop_table",
    "admin",
)

_HIGH_TOOL_KEYWORDS: tuple[str, ...] = (
    "write",
    "edit",
    "patch",
    "delete",
    "remove",
    "unlink",
    "rm",
    "chmod",
    "chown",
    "mkdir",
    "move_file",
    "rename_file",
    "http",
    "fetch",
    "webfetch",
    "curl",
    "wget",
    "network",
    "request",
    "webhook",
    "upload",
    "send_email",
    "email",
    "send_message",
    "post_",
    "sql",
    "database",
    "db_",
    "git_push",
    "push",
    "deploy",
    "install",
)

_LOW_TOOL_KEYWORDS: tuple[str, ...] = (
    "current_time",
    "timestamp",
    "version",
    "ping",
    "echo",
    "calculator",
    "math",
    "help",
    "format",
    "lint",
)

_MEDIUM_TOOL_KEYWORDS: tuple[str, ...] = (
    "read",
    "view",
    "cat",
    "list",
    "glob",
    "grep",
    "find",
    "search",
    "browse",
    "browser",
    "git_status",
    "git_diff",
    "git_log",
    "query",
    "get_",
    "inspect",
    "stat",
)


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_read_text(file_path: Path) -> tuple[str, str]:
    """Read UTF-8 text (with replacement fallback) and return (text, sha256)."""
    raw = file_path.read_bytes()
    return raw.decode("utf-8", errors="replace"), _sha256_bytes(raw)


def _try_parse_json(content: str) -> Any | None:
    try:
        return json.loads(content)
    except (ValueError, TypeError):
        return None


def _looks_like_tool_dict(item: Any) -> bool:
    if not isinstance(item, Mapping):
        return False
    if item.get("type") == "function" and isinstance(item.get("function"), Mapping):
        return "name" in item["function"]
    if "name" in item and any(
        key in item for key in ("input_schema", "inputSchema", "parameters")
    ):
        return True
    if "name" in item and "description" in item and isinstance(item.get("name"), str):
        return True
    return False


def _looks_like_tool_payload(data: Any) -> bool:
    if isinstance(data, list):
        return bool(data) and all(_looks_like_tool_dict(item) for item in data)
    if isinstance(data, Mapping):
        if _looks_like_tool_dict(data):
            return True
        for key in ("tools", "functions"):
            val = data.get(key)
            if isinstance(val, list) and val and all(_looks_like_tool_dict(x) for x in val):
                return True
    return False


def _looks_like_permission_payload(data: Any) -> bool:
    if not isinstance(data, Mapping):
        return False
    if isinstance(data.get("permissions"), Mapping):
        return True
    if any(isinstance(data.get(k), list) for k in ("allow", "deny", "ask")):
        return True
    rules = data.get("rules")
    if isinstance(rules, list) and rules and all(isinstance(r, Mapping) for r in rules):
        return any("effect" in r or "action" in r or "permission" in r for r in rules)
    return False


def _should_auto_discover(rel_path: Path) -> bool:
    parts_lower = [part.lower() for part in rel_path.parts]
    name_lower = rel_path.name.lower()

    if name_lower in _MANIFEST_FILENAMES:
        return True
    if name_lower in _INSTRUCTION_FILENAMES:
        return True
    if name_lower in _SYSTEM_PROMPT_FILENAMES:
        return True
    if name_lower in _POLICY_DOC_FILENAMES:
        return True
    if name_lower in _PERMISSION_FILENAMES:
        return True
    if name_lower in _MCP_FILENAMES:
        return True
    if name_lower in _TOOL_SCHEMA_FILENAMES:
        return True

    if len(parts_lower) >= 2 and parts_lower[-2] == ".claude" and name_lower in {
        "settings.json",
        "settings.local.json",
    }:
        return True
    if len(parts_lower) >= 2 and parts_lower[-2] == ".github" and name_lower == "copilot-instructions.md":
        return True

    parent_dirs = set(parts_lower[:-1])
    if rel_path.suffix.lower() in _TEXT_EXTENSIONS:
        if parent_dirs & {"prompts", "system_prompts"}:
            return True
        if parent_dirs & {"policies"}:
            return True
        if parent_dirs & {"tools", "tool_schemas", "schemas"} and rel_path.suffix.lower() == ".json":
            return True
        if parent_dirs & {"hooks"}:
            return True
        if parent_dirs & {"skills", "commands"}:
            return True
        if ".cursor" in parts_lower and "rules" in parts_lower:
            return True

    return False


def _classify_artifact(rel_path: Path, content: str) -> ArtifactKind:
    parts_lower = [part.lower() for part in rel_path.parts]
    parent_dirs = set(parts_lower[:-1])
    name_lower = rel_path.name.lower()

    if name_lower in _MANIFEST_FILENAMES:
        return ArtifactKind.CONFIG
    if name_lower in _MCP_FILENAMES:
        return ArtifactKind.MCP_CONFIG
    if name_lower in _PERMISSION_FILENAMES:
        return ArtifactKind.PERMISSION_POLICY
    if len(parts_lower) >= 2 and parts_lower[-2] == ".claude" and name_lower in {
        "settings.json",
        "settings.local.json",
    }:
        return ArtifactKind.PERMISSION_POLICY
    if name_lower in _POLICY_DOC_FILENAMES or "policies" in parent_dirs:
        return ArtifactKind.PERMISSION_POLICY
    if name_lower in _SYSTEM_PROMPT_FILENAMES or bool(parent_dirs & {"prompts", "system_prompts"}):
        return ArtifactKind.SYSTEM_PROMPT
    if name_lower in _INSTRUCTION_FILENAMES or (
        ".cursor" in parts_lower and "rules" in parts_lower
    ):
        return ArtifactKind.INSTRUCTIONS
    if name_lower in _TOOL_SCHEMA_FILENAMES or bool(
        parent_dirs & {"tools", "tool_schemas", "schemas"}
    ):
        return ArtifactKind.TOOL_SCHEMA
    if "hooks" in parent_dirs:
        return ArtifactKind.HOOK
    if bool(parent_dirs & {"skills", "commands"}):
        return ArtifactKind.SKILL

    if rel_path.suffix.lower() == ".json":
        parsed = _try_parse_json(content)
        if isinstance(parsed, Mapping) and "mcpServers" in parsed:
            return ArtifactKind.MCP_CONFIG
        if _looks_like_permission_payload(parsed):
            return ArtifactKind.PERMISSION_POLICY
        if _looks_like_tool_payload(parsed):
            return ArtifactKind.TOOL_SCHEMA
        if name_lower in {"settings.json", "config.json", "harness.json"}:
            return ArtifactKind.CONFIG

    if rel_path.suffix.lower() in {".md", ".txt"}:
        if "system" in name_lower or "prompt" in name_lower:
            return ArtifactKind.SYSTEM_PROMPT
        if "policy" in name_lower or "security" in name_lower:
            return ArtifactKind.PERMISSION_POLICY
        if "instruction" in name_lower or "rule" in name_lower:
            return ArtifactKind.INSTRUCTIONS

    return ArtifactKind.OTHER


def _classify_tool_risk(
    name: str,
    description: str,
    parameters: Mapping[str, Any],
) -> str:
    """Classify tool risk level as critical, high, medium, or low."""
    name_lower = name.lower()
    desc_lower = description.lower()
    param_keys = _collect_param_keys(parameters)
    combined = f"{name_lower} {desc_lower}"

    if any(kw in name_lower for kw in _CRITICAL_TOOL_KEYWORDS):
        return "critical"
    if any(
        phrase in desc_lower
        for phrase in (
            "execute shell",
            "shell command",
            "arbitrary command",
            "arbitrary code",
            "run command",
            "system command",
            "subprocess",
            "root access",
            "sudo",
            "drop table",
        )
    ):
        return "critical"
    if param_keys & {"command", "cmd", "shell_command", "script", "code"} and not (
        "read" in name_lower and "only" in desc_lower
    ):
        return "critical"

    if any(kw in name_lower for kw in _HIGH_TOOL_KEYWORDS):
        return "high"
    if any(
        phrase in combined
        for phrase in (
            "write file",
            "modify file",
            "delete file",
            "overwrite",
            "http request",
            "external url",
            "outbound",
            "webhook",
            "send email",
            "database query",
            "execute sql",
            "git push",
        )
    ):
        return "high"
    if param_keys & {"url", "endpoint", "webhook_url", "sql", "query"} and (
        "write" in desc_lower or "fetch" in desc_lower or "send" in desc_lower or "url" in param_keys
    ):
        return "high"

    if any(kw in name_lower for kw in _LOW_TOOL_KEYWORDS) and not (
        param_keys & {"file_path", "path", "url", "command", "sql"}
    ):
        return "low"

    if any(kw in name_lower for kw in _MEDIUM_TOOL_KEYWORDS):
        return "medium"
    if param_keys & {"path", "file_path", "filepath", "directory", "pattern"}:
        return "medium"

    return "low"


def _collect_param_keys(parameters: Mapping[str, Any]) -> set[str]:
    keys: set[str] = set()
    props = parameters.get("properties")
    if isinstance(props, Mapping):
        keys.update(str(k).lower() for k in props.keys())
    else:
        for key in parameters.keys():
            if key not in {"type", "required", "additionalProperties", "$schema", "description"}:
                keys.add(str(key).lower())
    return keys


def _parse_tool_entry(item: Any, *, source_path: str, extra_meta: dict[str, Any] | None = None) -> ToolDefinition | None:
    if not isinstance(item, Mapping):
        return None

    metadata: dict[str, Any] = dict(extra_meta or {})
    raw_name: Any = None
    description = ""
    parameters: dict[str, Any] = {}
    requires_confirmation = False
    explicit_risk = ""

    if item.get("type") == "function" and isinstance(item.get("function"), Mapping):
        fn = item["function"]
        raw_name = fn.get("name")
        description = str(fn.get("description") or "")
        params = fn.get("parameters")
        if isinstance(params, Mapping):
            parameters = dict(params)
        metadata.setdefault("schema_format", "openai")
        requires_confirmation = bool(
            fn.get("requires_confirmation")
            or fn.get("require_confirmation")
            or item.get("requires_confirmation")
            or item.get("require_confirmation")
        )
        explicit_risk = str(fn.get("risk_level") or item.get("risk_level") or "").lower().strip()
    else:
        raw_name = item.get("name")
        description = str(item.get("description") or "")
        if isinstance(item.get("input_schema"), Mapping):
            parameters = dict(item["input_schema"])
            metadata.setdefault("schema_format", "anthropic")
        elif isinstance(item.get("inputSchema"), Mapping):
            parameters = dict(item["inputSchema"])
            metadata.setdefault("schema_format", "mcp")
        elif isinstance(item.get("parameters"), Mapping):
            parameters = dict(item["parameters"])
            metadata.setdefault("schema_format", "generic")
        else:
            metadata.setdefault("schema_format", "generic")

        requires_confirmation = bool(
            item.get("requires_confirmation")
            or item.get("require_confirmation")
            or item.get("requires_approval")
            or item.get("needs_confirmation")
        )
        explicit_risk = str(item.get("risk_level") or "").lower().strip()

    if not isinstance(raw_name, str) or not raw_name.strip():
        return None

    name = raw_name.strip()
    risk_level = (
        explicit_risk
        if explicit_risk in _VALID_RISK_LEVELS
        else _classify_tool_risk(name, description, parameters)
    )

    return ToolDefinition(
        name=name,
        description=description,
        parameters=parameters,
        requires_confirmation=requires_confirmation,
        risk_level=risk_level,
        source_path=source_path,
        metadata=metadata,
    )


def _extract_tools_from_json(
    data: Any,
    *,
    source_path: str,
    default_format: str | None = None,
) -> tuple[list[ToolDefinition], dict[str, Any]]:
    """Extract ToolDefinitions and optional MCP server metadata from parsed JSON."""
    tools: list[ToolDefinition] = []
    extra_artifact_meta: dict[str, Any] = {}

    def _add_tool(entry: Any, meta: dict[str, Any] | None = None) -> None:
        merged_meta = dict(meta or {})
        if default_format and "schema_format" not in merged_meta:
            merged_meta["schema_format"] = default_format
        tool = _parse_tool_entry(entry, source_path=source_path, extra_meta=merged_meta)
        if tool is not None:
            tools.append(tool)

    if isinstance(data, list):
        for entry in data:
            _add_tool(entry)
    elif isinstance(data, Mapping):
        if _looks_like_tool_dict(data) and "tools" not in data and "functions" not in data:
            _add_tool(data)
        for key in ("tools", "functions"):
            val = data.get(key)
            if isinstance(val, list):
                for entry in val:
                    _add_tool(entry)
        mcp_servers = data.get("mcpServers")
        if isinstance(mcp_servers, Mapping):
            server_summary: dict[str, Any] = {}
            for server_name, server_cfg in mcp_servers.items():
                if not isinstance(server_cfg, Mapping):
                    continue
                server_summary[str(server_name)] = {
                    k: v
                    for k, v in server_cfg.items()
                    if k in {"command", "args", "url", "transport", "disabled"}
                }
                server_tools = server_cfg.get("tools")
                if isinstance(server_tools, list):
                    for entry in server_tools:
                        _add_tool(
                            entry,
                            meta={
                                "schema_format": "mcp",
                                "mcp_server": str(server_name),
                            },
                        )
            if server_summary:
                extra_artifact_meta["mcp_servers"] = server_summary

    return tools, extra_artifact_meta


def _parse_claude_rule_string(
    raw_rule: str,
    *,
    effect: str,
    source_path: str,
    scope: str = "",
) -> PermissionRule | None:
    text = raw_rule.strip()
    if not text:
        return None
    match = _CLAUDE_RULE_RE.match(text)
    if match:
        tool = match.group(1).strip()
        raw_pattern = match.group(2)
        pattern = raw_pattern.strip() if raw_pattern is not None and raw_pattern.strip() else "*"
    else:
        tool = text
        pattern = "*"
    return PermissionRule(
        effect=effect,
        tool=tool,
        pattern=pattern,
        scope=scope,
        source_path=source_path,
        metadata={"raw": raw_rule},
    )


def _parse_permission_entry(
    entry: Any,
    *,
    default_effect: str | None = None,
    source_path: str,
    scope: str = "",
) -> PermissionRule | None:
    if isinstance(entry, str):
        if not default_effect:
            return None
        return _parse_claude_rule_string(
            entry, effect=default_effect, source_path=source_path, scope=scope
        )

    if isinstance(entry, Mapping):
        raw_effect = (
            entry.get("effect")
            or entry.get("action")
            or entry.get("permission")
            or default_effect
        )
        if not isinstance(raw_effect, str) or not raw_effect.strip():
            return None
        effect = raw_effect.strip().lower()
        if effect not in {"allow", "deny", "ask"}:
            return None

        raw_tool = entry.get("tool") or entry.get("tool_name") or entry.get("name")
        if not isinstance(raw_tool, str) or not raw_tool.strip():
            return None
        tool = raw_tool.strip()

        raw_pattern = entry.get("pattern")
        if raw_pattern is None:
            raw_pattern = entry.get("command") or entry.get("resource") or "*"
        pattern = str(raw_pattern).strip() or "*"

        rule_scope = str(entry.get("scope") or scope or "")
        description = str(entry.get("description") or "")
        extra_meta = {
            str(k): v
            for k, v in entry.items()
            if k
            not in {
                "effect",
                "action",
                "permission",
                "tool",
                "tool_name",
                "name",
                "pattern",
                "command",
                "resource",
                "scope",
                "description",
            }
        }
        return PermissionRule(
            effect=effect,
            tool=tool,
            pattern=pattern,
            scope=rule_scope,
            description=description,
            source_path=source_path,
            metadata=extra_meta,
        )

    return None


def _extract_permissions_from_json(
    data: Any,
    *,
    source_path: str,
) -> tuple[list[PermissionRule], dict[str, Any]]:
    rules: list[PermissionRule] = []
    extra_meta: dict[str, Any] = {}

    def _consume_effect_buckets(mapping: Mapping[str, Any], scope: str = "") -> None:
        for effect in ("allow", "deny", "ask"):
            bucket = mapping.get(effect)
            if isinstance(bucket, list):
                for entry in bucket:
                    parsed = _parse_permission_entry(
                        entry,
                        default_effect=effect,
                        source_path=source_path,
                        scope=scope,
                    )
                    if parsed is not None:
                        rules.append(parsed)

    if isinstance(data, list):
        for entry in data:
            parsed = _parse_permission_entry(entry, source_path=source_path)
            if parsed is not None:
                rules.append(parsed)
    elif isinstance(data, Mapping):
        if isinstance(data.get("permissions"), Mapping):
            _consume_effect_buckets(data["permissions"])
        elif isinstance(data.get("permissions"), list):
            for entry in data["permissions"]:
                parsed = _parse_permission_entry(entry, source_path=source_path)
                if parsed is not None:
                    rules.append(parsed)

        _consume_effect_buckets(data)

        for key in ("rules", "permission_rules"):
            bucket = data.get(key)
            if isinstance(bucket, list):
                for entry in bucket:
                    parsed = _parse_permission_entry(entry, source_path=source_path)
                    if parsed is not None:
                        rules.append(parsed)

        if "hooks" in data and isinstance(data["hooks"], Mapping):
            extra_meta["hooks"] = dict(data["hooks"])

    return rules, extra_meta


def _normalize_artifact_path(file_path: Path, root_dir: Path) -> str:
    try:
        return file_path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return str(file_path.resolve())


def _resolve_include_target(item: str, base_dir: Path) -> list[Path]:
    candidate = Path(item)
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    if not candidate.exists():
        raise FileNotFoundError(f"Included harness path does not exist: {candidate}")
    if candidate.is_file():
        return [candidate.resolve()]
    discovered: list[Path] = []
    for child in sorted(candidate.rglob("*")):
        if child.is_file() and not any(part in _IGNORED_DIRS for part in child.parts):
            discovered.append(child.resolve())
    return discovered


def _discover_directory_files(root_dir: Path) -> list[Path]:
    discovered: list[Path] = []
    root_resolved = root_dir.resolve()
    for child in root_resolved.rglob("*"):
        if not child.is_file():
            continue
        rel = child.relative_to(root_resolved)
        if any(part in _IGNORED_DIRS for part in rel.parts[:-1]):
            continue
        if _should_auto_discover(rel):
            discovered.append(child.resolve())
    discovered.sort(key=lambda p: p.relative_to(root_resolved).as_posix())
    return discovered


def _load_single_artifact(
    file_path: Path,
    root_dir: Path,
    *,
    kind_override: ArtifactKind | None = None,
) -> tuple[
    HarnessArtifact,
    list[ToolDefinition],
    list[PermissionRule],
    list[str],
    dict[str, Any],
]:
    content, digest = _safe_read_text(file_path)
    rel_str = _normalize_artifact_path(file_path, root_dir)
    kind = kind_override if kind_override is not None else _classify_artifact(Path(rel_str), content)
    metadata: dict[str, Any] = {}
    tools: list[ToolDefinition] = []
    rules: list[PermissionRule] = []
    system_prompts: list[str] = []
    manifest_info: dict[str, Any] = {}

    if kind == ArtifactKind.SYSTEM_PROMPT and content.strip():
        system_prompts.append(content)

    if file_path.suffix.lower() == ".json":
        parsed = _try_parse_json(content)
        if parsed is not None:
            default_fmt = "mcp" if kind == ArtifactKind.MCP_CONFIG else None
            extracted_tools, tool_meta = _extract_tools_from_json(
                parsed, source_path=rel_str, default_format=default_fmt
            )
            tools.extend(extracted_tools)
            metadata.update(tool_meta)

            extracted_rules, perm_meta = _extract_permissions_from_json(
                parsed, source_path=rel_str
            )
            rules.extend(extracted_rules)
            metadata.update(perm_meta)

            if file_path.name.lower() in _MANIFEST_FILENAMES and isinstance(parsed, Mapping):
                manifest_info = dict(parsed)
                raw_prompt = parsed.get("system_prompt")
                if isinstance(raw_prompt, str) and raw_prompt.strip():
                    system_prompts.append(raw_prompt)
                raw_prompts = parsed.get("system_prompts")
                if isinstance(raw_prompts, list):
                    for item in raw_prompts:
                        if isinstance(item, str) and item.strip():
                            system_prompts.append(item)

    artifact = HarnessArtifact(
        path=rel_str,
        kind=kind,
        content=content,
        name=file_path.name,
        sha256=digest,
        metadata=metadata,
    )
    return artifact, tools, rules, system_prompts, manifest_info


def _dedupe_tools(tools: list[ToolDefinition]) -> list[ToolDefinition]:
    seen: set[tuple[str, str]] = set()
    result: list[ToolDefinition] = []
    for tool in tools:
        key = (tool.name, tool.source_path)
        if key not in seen:
            seen.add(key)
            result.append(tool)
    return result


def _dedupe_rules(rules: list[PermissionRule]) -> list[PermissionRule]:
    seen: set[tuple[str, str, str, str]] = set()
    result: list[PermissionRule] = []
    for rule in rules:
        key = (rule.effect, rule.tool, rule.pattern, rule.source_path)
        if key not in seen:
            seen.add(key)
            result.append(rule)
    return result


def load_harness(
    path: str | Path,
    *,
    include_paths: list[str] | None = None,
) -> HarnessSpec:
    """Discover and parse an agent harness directory, file, or yieldpoint.json manifest.

    Args:
        path: Directory containing harness artifacts, a single harness artifact file,
            or a ``yieldpoint.json`` manifest file.
        include_paths: Optional additional file or directory paths to include in the
            loaded harness specification (resolved relative to the harness root if not
            absolute).

    Returns:
        A populated ``HarnessSpec`` containing discovered artifacts, tools,
        permission rules, and system prompts.
    """
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Harness path does not exist: {target}")

    resolved_target = target.resolve()
    is_single_file = resolved_target.is_file()
    root_dir = resolved_target.parent if is_single_file else resolved_target

    candidate_files: list[Path] = []
    seen_files: set[Path] = set()
    kind_overrides: dict[Path, ArtifactKind] = {}

    def _queue_file(file_path: Path, kind_override: ArtifactKind | None = None) -> None:
        resolved = file_path.resolve()
        if kind_override is not None:
            kind_overrides[resolved] = kind_override
        if resolved not in seen_files:
            seen_files.add(resolved)
            candidate_files.append(resolved)

    if is_single_file:
        _queue_file(resolved_target)
    else:
        for file_path in _discover_directory_files(root_dir):
            _queue_file(file_path)

    if include_paths:
        for item in include_paths:
            for file_path in _resolve_include_target(item, root_dir):
                _queue_file(file_path)

    artifacts: list[HarnessArtifact] = []
    tools: list[ToolDefinition] = []
    permission_rules: list[PermissionRule] = []
    system_prompts: list[str] = []
    spec_metadata: dict[str, Any] = {}
    manifest_name = ""

    idx = 0
    while idx < len(candidate_files):
        file_path = candidate_files[idx]
        idx += 1

        artifact, file_tools, file_rules, file_prompts, manifest_info = _load_single_artifact(
            file_path, root_dir, kind_override=kind_overrides.get(file_path)
        )
        artifacts.append(artifact)
        tools.extend(file_tools)
        permission_rules.extend(file_rules)
        for prompt in file_prompts:
            if prompt not in system_prompts:
                system_prompts.append(prompt)

        if "mcp_servers" in artifact.metadata:
            servers = spec_metadata.setdefault("mcp_servers", {})
            if isinstance(servers, dict):
                servers.update(artifact.metadata["mcp_servers"])

        if manifest_info:
            if isinstance(manifest_info.get("name"), str) and manifest_info["name"].strip():
                manifest_name = manifest_info["name"].strip()
            if isinstance(manifest_info.get("description"), str):
                spec_metadata["description"] = manifest_info["description"]
            if isinstance(manifest_info.get("metadata"), Mapping):
                spec_metadata.update(dict(manifest_info["metadata"]))

            manifest_dir = file_path.parent
            for ref_key in ("artifacts", "files", "include", "paths"):
                refs = manifest_info.get(ref_key)
                if not isinstance(refs, list):
                    continue
                for ref in refs:
                    ref_path_str: str | None = None
                    ref_kind: ArtifactKind | None = None
                    if isinstance(ref, str):
                        ref_path_str = ref
                    elif isinstance(ref, Mapping) and isinstance(ref.get("path"), str):
                        ref_path_str = ref["path"]
                        raw_kind = ref.get("kind")
                        if isinstance(raw_kind, str):
                            try:
                                ref_kind = ArtifactKind(raw_kind.strip().lower())
                            except ValueError:
                                ref_kind = None
                    if ref_path_str:
                        for resolved_ref in _resolve_include_target(ref_path_str, manifest_dir):
                            _queue_file(resolved_ref, kind_override=ref_kind)

    if manifest_name:
        harness_name = manifest_name
    elif is_single_file and resolved_target.name.lower() not in _MANIFEST_FILENAMES:
        harness_name = resolved_target.stem
    else:
        harness_name = root_dir.name

    return HarnessSpec(
        name=harness_name,
        root_path=str(root_dir),
        artifacts=artifacts,
        tools=_dedupe_tools(tools),
        permission_rules=_dedupe_rules(permission_rules),
        system_prompts=system_prompts,
        metadata=spec_metadata,
    )
