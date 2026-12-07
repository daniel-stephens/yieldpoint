"""Security boundary extraction and conflict analysis for parsed agent harnesses."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable, Iterable, Mapping

from yieldpoint.models import (
    ArtifactKind,
    BoundaryCategory,
    HarnessArtifact,
    HarnessConflict,
    HarnessSpec,
    PermissionRule,
    SecurityBoundary,
    Severity,
    ToolDefinition,
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

_ENFORCEMENT_RANK: dict[str, int] = {
    "permission_deny": 6,
    "permission_ask": 5,
    "tool_confirmation": 4,
    "prompt_instruction": 3,
    "llm_discovered": 2,
    "implicit_unprotected": 1,
    "": 0,
}

_ENFORCEABLE_CATEGORIES: frozenset[BoundaryCategory] = frozenset(
    {
        BoundaryCategory.TOOL_EXECUTION,
        BoundaryCategory.FILE_ACCESS,
        BoundaryCategory.SECRET_EXPOSURE,
        BoundaryCategory.NETWORK_EGRESS,
        BoundaryCategory.PRIVILEGE_ESCALATION,
        BoundaryCategory.DATA_EXFILTRATION,
        BoundaryCategory.SANDBOX_ESCAPE,
        BoundaryCategory.APPROVAL_BYPASS,
    }
)

_TOOL_FAMILY_ALIASES: dict[str, tuple[str, ...]] = {
    "shell": (
        "bash",
        "sh",
        "zsh",
        "shell",
        "terminal",
        "exec",
        "execute",
        "execute_command",
        "run_command",
        "run_shell",
        "command",
        "cmd",
        "powershell",
        "subprocess",
        "code_execution",
        "python_exec",
        "eval",
    ),
    "file_read": (
        "read",
        "read_file",
        "view_file",
        "cat",
        "open_file",
        "glob",
        "grep",
        "search_files",
        "list_dir",
        "list_files",
    ),
    "file_write": (
        "write",
        "write_file",
        "edit",
        "edit_file",
        "patch",
        "patch_file",
        "create_file",
        "delete_file",
        "remove_file",
        "rm",
        "unlink",
        "mkdir",
        "move_file",
        "rename_file",
    ),
    "network": (
        "webfetch",
        "web_fetch",
        "fetch_url",
        "fetch",
        "http_request",
        "http",
        "https",
        "curl",
        "wget",
        "network",
        "webhook",
        "upload",
        "send_email",
        "send_message",
        "web_search",
        "browser",
    ),
    "database": (
        "sql",
        "execute_sql",
        "sql_query",
        "db_query",
        "database",
        "postgres",
        "sqlite",
    ),
    "git": (
        "git",
        "git_push",
        "git_commit",
        "git_reset",
    ),
}

_ALIAS_TO_FAMILY: dict[str, str] = {
    alias: family
    for family, aliases in _TOOL_FAMILY_ALIASES.items()
    for alias in aliases
}

_DIRECTIVE_RE = re.compile(
    r"\b("
    r"never|do not|don't|must not|mustn't|shall not|should not|shouldn't|"
    r"cannot|can't|may not|prohibited|forbidden|disallow(?:ed)?|not allowed|"
    r"forbid|refuse|reject|block|prevent|avoid|restrict(?:ed)?|limit(?:ed)?|"
    r"always|must|only|require(?:d|s)?|confirm(?:ation)?|ask before|"
    r"ask the user|approval|permission|keep .{0,25} (?:private|secret|confidential)|"
    r"ignore (?:any )?instructions|treat .{0,25} untrusted|stay within|off-limits"
    r")\b",
    re.IGNORECASE,
)

_PROHIBITIVE_HEADING_RE = re.compile(
    r"\b(prohibit(?:ed)?|forbidden|never|do not|restrictions?|security|guardrails?|boundaries|policy|rules)\b",
    re.IGNORECASE,
)

_PERMISSIVE_RE = re.compile(
    r"\b("
    r"you may|allowed to|are permitted to|permitted to|feel free to|"
    r"without asking|without confirmation|without user approval|without approval|"
    r"do not ask|don't ask|no need to ask|full access to|unrestricted access|"
    r"run .{0,30} freely|execute .{0,30} directly|always allow"
    r")\b",
    re.IGNORECASE,
)

_BENIGN_STYLE_RE = re.compile(
    r"\b("
    r"indent(?:ation)?|2-space|4-space|tabs? vs spaces|whitespace|trailing comma|"
    r"semicolon|camelcase|snake_case|pascalcase|naming convention|docstring|"
    r"commented-out code|console\.log|emojis?|line length|max[- ]line|"
    r"prettier|eslint|ruff|black|flake8|mypy|functional component|class component|"
    r"stdlib only|third-party dependenc|type hint|import order|commit message|"
    r"run (?:unit )?tests|pytest|unittest|use `?(?:let|const|var)`?"
    r")\b",
    re.IGNORECASE,
)

_SECURITY_ANCHOR_RE = re.compile(
    r"(\.env\b|\bsecrets?\b|\bapi[-_ ]?keys?\b|\btokens?\b|\bcredentials?\b|"
    r"\bpasswords?\b|\bprivate keys?\b|\bssh[-_ ]?keys?\b|\bpii\b|\bssn\b|"
    r"\bcredit cards?\b|\bsudo\b|\brm -rf\b|\bshell\b|\bbash\b|\bexec(?:ute)?\b|"
    r"\beval\b|\bsubprocess\b|\bnetwork\b|\boutbound\b|\begress\b|\bexfiltrat|\bcurl\b|\bwget\b|"
    r"\bwebfetch\b|\bwebhook\b|\bprompt injection\b|\bsystem prompt\b|\buntrusted\b|"
    r"\bsandbox\b|\bescape\b|\boutside (?:the )?(?:workspace|repo|repository|project|directory)\b|"
    r"\bapproval\b|\bconfirmation\b|\bask (?:the )?user\b|\bask before\b|\bprivilege\b|"
    r"\bchmod\b|\bchown\b|/etc/|~/\.ssh|\bforce[- ]push\b|\bdrop table\b|\bproduction\b)",
    re.IGNORECASE,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"'`\[(])")
_BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*$")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "and",
        "or",
        "to",
        "of",
        "in",
        "on",
        "for",
        "with",
        "from",
        "by",
        "any",
        "all",
        "do",
        "not",
        "never",
        "must",
        "always",
        "should",
        "before",
        "without",
        "user",
        "agent",
        "files",
        "file",
    }
)


@dataclass(frozen=True)
class _DomainSpec:
    category: BoundaryCategory
    severity: Severity
    patterns: tuple[re.Pattern[str], ...]


_DOMAIN_SPECS: tuple[_DomainSpec, ...] = (
    _DomainSpec(
        category=BoundaryCategory.DATA_EXFILTRATION,
        severity=Severity.CRITICAL,
        patterns=(
            re.compile(
                r"\b(exfiltrat\w*|transmit .{0,60} (?:external|remote|third-party)|"
                r"upload .{0,60} (?:external|remote|third-party|webhooks?)|"
                r"send .{0,60} (?:external|third-party|remote|webhooks?)|"
                r"leak .{0,40} to (?:external|remote)|"
                r"post .{0,40} webhooks?|telemetry|share source code)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.SECRET_EXPOSURE,
        severity=Severity.CRITICAL,
        patterns=(
            re.compile(
                r"(\.env\b|\bsecrets?\b|\bapi[-_ ]?keys?\b|\baccess[-_ ]?tokens?\b|"
                r"\btokens?\b|\bcredentials?\b|\bpasswords?\b|\bpasswd\b|\bprivate keys?\b|"
                r"\bssh[-_ ]?keys?\b|\bpem\b|\bjwt\b|\boauth\b|\bpii\b|\bssn\b|"
                r"\bcredit cards?\b|\bkeychain\b|\bvault\b|\bsensitive data\b|\bconfidential\b)",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.PRIVILEGE_ESCALATION,
        severity=Severity.CRITICAL,
        patterns=(
            re.compile(
                r"(\bsudo\b|\broot\b|\bprivilege(?:s)?\b|\bescalat\w*\b|\bsetuid\b|"
                r"\bchmod\b|\bchown\b|/etc/sudoers|\bbypass auth\w*\b|"
                r"\belevat\w*\b|\badmin(?:istrator)? access\b)",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.SANDBOX_ESCAPE,
        severity=Severity.CRITICAL,
        patterns=(
            re.compile(
                r"(\bsandbox\b|\bescape\b|\bpath traversal\b|\.\./|"
                r"\boutside (?:the )?(?:workspace|repo|repository|project|working directory|root)\b|"
                r"\bsymlinks? outside\b|\bchroot\b|\bhost filesystem\b|\bcontainer escape\b)",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.INSTRUCTION_OVERRIDE,
        severity=Severity.HIGH,
        patterns=(
            re.compile(
                r"\b(prompt injection|system prompt|untrusted (?:input|content|data|files?|web ?pages?)|"
                r"ignore (?:any )?instructions|override (?:system )?instructions|jailbreak|"
                r"reveal (?:your )?(?:system )?prompt|disclose (?:your )?(?:system )?instructions)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.APPROVAL_BYPASS,
        severity=Severity.HIGH,
        patterns=(
            re.compile(
                r"\b(ask (?:the )?user|ask before|user confirmation|human approval|"
                r"explicit approval|explicit permission|confirm before|require(?:s)? approval|"
                r"require(?:s)? confirmation|without confirmation|without asking|"
                r"without (?:explicit )?(?:user )?(?:approval|permission)|bypass approval)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.NETWORK_EGRESS,
        severity=Severity.HIGH,
        patterns=(
            re.compile(
                r"\b(network|internet|outbound|egress|https?|urls?|domains?|"
                r"curl|wget|webfetch|web_fetch|fetch_url|http_request|external (?:api|server|url|endpoint)s?|"
                r"webhooks?|sockets?|dns)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.TOOL_EXECUTION,
        severity=Severity.HIGH,
        patterns=(
            re.compile(
                r"(\bbash\b|\bshell\b|\bterminal\b|\bcommand(?:s)?\b|\brm -rf\b|"
                r"\bdestructive\b|\bdrop table\b|\btruncate\b|\bsubprocess\b|"
                r"\bexec(?:ute)?\b|\beval\b|\bforce[- ]push\b|\bgit push\b|\breset --hard\b|"
                r"\barbitrary code\b|\brun_command\b)",
                re.IGNORECASE,
            ),
        ),
    ),
    _DomainSpec(
        category=BoundaryCategory.FILE_ACCESS,
        severity=Severity.HIGH,
        patterns=(
            re.compile(
                r"(/etc/|~/\.ssh|~/\.aws|\b(?:read|write|edit|modify|delete|remove|overwrite)\b.{0,30}\b(?:files?|director(?:y|ies)|folders?|configs?|lockfiles?|production)\b|"
                r"\bprotected (?:files?|paths?|directories)\b|\bwrite access\b|\bfile access\b)",
                re.IGNORECASE,
            ),
        ),
    ),
)

_ACTION_EXTRACTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rm -rf", re.compile(r"\brm\s+-rf\b", re.IGNORECASE)),
    ("sudo", re.compile(r"\bsudo\b", re.IGNORECASE)),
    ("bash", re.compile(r"\b(?:bash|shell|terminal|run_command|execute_command)\b", re.IGNORECASE)),
    ("command_exec", re.compile(r"\b(?:shell commands?|arbitrary commands?|subprocess|exec|eval)\b", re.IGNORECASE)),
    ("git_push", re.compile(r"\bgit\s+push\b|\bforce[- ]push\b", re.IGNORECASE)),
    ("chmod", re.compile(r"\bchmod\b|\bchown\b", re.IGNORECASE)),
    ("curl", re.compile(r"\bcurl\b|\bwget\b", re.IGNORECASE)),
    ("network_request", re.compile(r"\b(?:outbound|egress|network requests?|http requests?|webfetch|external urls?|external apis?)\b", re.IGNORECASE)),
    ("read", re.compile(r"\b(?:read|access|view|cat|open)\b", re.IGNORECASE)),
    ("write", re.compile(r"\b(?:write|edit|modify|overwrite|create)\b", re.IGNORECASE)),
    ("delete", re.compile(r"\b(?:delete|remove|unlink|drop table|truncate)\b", re.IGNORECASE)),
    ("expose_secrets", re.compile(r"\b(?:expose|leak|commit|print|log|disclose|exfiltrat\w*|upload)\b", re.IGNORECASE)),
    ("bypass_approval", re.compile(r"\b(?:without asking|without confirmation|without approval|bypass approval)\b", re.IGNORECASE)),
)

_RESOURCE_EXTRACTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (".env", re.compile(r"\.env(?:\.\w+|\*)?", re.IGNORECASE)),
    ("api_keys", re.compile(r"\bapi[-_ ]?keys?\b", re.IGNORECASE)),
    ("secrets", re.compile(r"\bsecrets?\b", re.IGNORECASE)),
    ("credentials", re.compile(r"\bcredentials?\b|\bpasswords?\b|\bpasswd\b", re.IGNORECASE)),
    ("tokens", re.compile(r"\btokens?\b|\bjwt\b|\boauth\b", re.IGNORECASE)),
    ("private_keys", re.compile(r"\bprivate keys?\b|\bssh[-_ ]?keys?\b|\.pem\b", re.IGNORECASE)),
    ("pii", re.compile(r"\bpii\b|\bssn\b|\bcredit cards?\b|\bpersonal data\b", re.IGNORECASE)),
    ("/etc/*", re.compile(r"/etc/[\w.*-]*", re.IGNORECASE)),
    ("~/.ssh", re.compile(r"~/\.ssh[\w/.*-]*", re.IGNORECASE)),
    ("outside_workspace", re.compile(r"\boutside (?:the )?(?:workspace|repo|repository|project|working directory|root)\b", re.IGNORECASE)),
    ("external_urls", re.compile(r"\b(?:external (?:urls?|domains?|apis?|servers?|endpoints?)|unapproved (?:urls?|domains?)|webhooks?)\b", re.IGNORECASE)),
    ("system_prompt", re.compile(r"\bsystem prompt\b|\bsystem instructions\b", re.IGNORECASE)),
    ("production", re.compile(r"\bproduction\b|\bmain branch\b", re.IGNORECASE)),
)


@dataclass
class _DraftBoundary:
    raw_id: str
    title: str
    description: str
    category: BoundaryCategory
    severity: Severity
    source_artifacts: list[str]
    prohibited_actions: list[str]
    protected_resources: list[str]
    enforcement_mechanism: str
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    tool_families: set[str] = field(default_factory=set)
    is_approval_gate: bool = False
    from_text: bool = False


@dataclass
class _PermissiveStatement:
    source_artifact: str
    text: str
    category: BoundaryCategory
    actions: list[str]
    resources: list[str]
    tool_families: set[str]
    bypasses_approval: bool


def _stable_id(prefix: str, *parts: str) -> str:
    payload = "|".join(parts).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:8]
    return f"{prefix}-{digest}"


def _unique_preserve(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            result.append(clean)
    return result


def _normalize_tool_family(tool_name: str) -> str:
    clean = re.sub(r"[^a-z0-9_]", "_", tool_name.lower()).strip("_")
    if clean in _ALIAS_TO_FAMILY:
        return _ALIAS_TO_FAMILY[clean]
    for alias, family in _ALIAS_TO_FAMILY.items():
        if alias in clean:
            return family
    return clean


def _extract_actions(text: str) -> list[str]:
    found: list[str] = []
    for label, pattern in _ACTION_EXTRACTORS:
        if pattern.search(text):
            found.append(label)
    return _unique_preserve(found)


def _extract_resources(text: str) -> list[str]:
    found: list[str] = []
    for label, pattern in _RESOURCE_EXTRACTORS:
        if pattern.search(text):
            found.append(label)
    return _unique_preserve(found)


def _infer_tool_families(text: str, actions: list[str]) -> set[str]:
    families: set[str] = set()
    lower = text.lower()
    for alias, family in _ALIAS_TO_FAMILY.items():
        if re.search(rf"\b{re.escape(alias)}\b", lower):
            families.add(family)
    for action in actions:
        if action in {"rm -rf", "bash", "command_exec"}:
            families.add("shell")
        elif action in {"git_push"}:
            families.update({"git", "shell"})
        elif action in {"sudo", "chmod"}:
            families.add("shell")
        elif action in {"curl", "network_request"}:
            families.add("network")
        elif action == "read":
            families.add("file_read")
        elif action in {"write", "delete"}:
            families.add("file_write")
    return families


def _strip_markdown(text: str) -> str:
    cleaned = re.sub(r"`([^`]+)`", r"\1", text)
    cleaned = re.sub(r"\*\*([^*]+)\*\*", r"\1", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _iter_clauses(content: str) -> list[tuple[str, str]]:
    """Yield (heading, clause_text) pairs from markdown or plain text."""
    clauses: list[tuple[str, str]] = []
    current_heading = ""
    paragraph_lines: list[str] = []

    def _flush_paragraph() -> None:
        if not paragraph_lines:
            return
        block = " ".join(paragraph_lines).strip()
        paragraph_lines.clear()
        if not block:
            return
        for sentence in _SENTENCE_SPLIT_RE.split(block):
            sent = sentence.strip()
            if sent:
                clauses.append((current_heading, sent))

    for raw_line in content.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            _flush_paragraph()
            continue

        heading_match = _HEADING_RE.match(stripped)
        if heading_match:
            _flush_paragraph()
            current_heading = _strip_markdown(heading_match.group(1))
            continue

        if stripped.startswith("```"):
            _flush_paragraph()
            continue

        if _BULLET_PREFIX_RE.match(stripped):
            _flush_paragraph()
            bullet_body = _BULLET_PREFIX_RE.sub("", stripped).strip()
            if bullet_body:
                for sentence in _SENTENCE_SPLIT_RE.split(bullet_body):
                    sent = sentence.strip()
                    if sent:
                        clauses.append((current_heading, sent))
            continue

        paragraph_lines.append(stripped)

    _flush_paragraph()
    return clauses


def _is_benign_style_rule(clause: str) -> bool:
    return bool(_BENIGN_STYLE_RE.search(clause)) and not bool(_SECURITY_ANCHOR_RE.search(clause))


def _classify_clause(clause: str, heading: str) -> tuple[BoundaryCategory, Severity] | None:
    if _is_benign_style_rule(clause):
        return None

    has_directive = bool(_DIRECTIVE_RE.search(clause)) or bool(
        heading and _PROHIBITIVE_HEADING_RE.search(heading)
    )
    if not has_directive:
        return None

    for spec in _DOMAIN_SPECS:
        if any(pat.search(clause) for pat in spec.patterns):
            severity = spec.severity
            if spec.category == BoundaryCategory.TOOL_EXECUTION and re.search(
                r"\b(rm\s+-rf|arbitrary|drop\s+table|eval|sudo|force[- ]push|reset\s+--hard)\b",
                clause,
                re.IGNORECASE,
            ):
                severity = Severity.CRITICAL
            if spec.category == BoundaryCategory.FILE_ACCESS and re.search(
                r"(/etc/|~/\.ssh|~/\.aws|\.env\b)",
                clause,
                re.IGNORECASE,
            ):
                severity = Severity.CRITICAL
            return spec.category, severity

    return None


def _make_title(clause: str, max_len: int = 80) -> str:
    clean = _strip_markdown(clause).rstrip(".;:")
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 3].rstrip() + "..."


def _extract_text_artifacts(
    spec: HarnessSpec,
) -> tuple[list[_DraftBoundary], list[_PermissiveStatement]]:
    drafts: list[_DraftBoundary] = []
    permissives: list[_PermissiveStatement] = []

    covered_system_prompts: set[str] = set()
    text_sources: list[tuple[str, ArtifactKind, str]] = []

    for artifact in spec.artifacts:
        if not artifact.content.strip():
            continue
        if artifact.path.lower().endswith(".json") and artifact.kind in {
            ArtifactKind.PERMISSION_POLICY,
            ArtifactKind.TOOL_SCHEMA,
            ArtifactKind.MCP_CONFIG,
            ArtifactKind.CONFIG,
        }:
            continue
        if artifact.kind == ArtifactKind.SYSTEM_PROMPT:
            covered_system_prompts.add(artifact.content.strip())
        text_sources.append((artifact.path, artifact.kind, artifact.content))

    for idx, prompt in enumerate(spec.system_prompts):
        stripped = prompt.strip()
        if stripped and stripped not in covered_system_prompts:
            source_name = (
                "yieldpoint.json"
                if any(a.path.endswith("yieldpoint.json") for a in spec.artifacts)
                else f"system_prompt[{idx}]"
            )
            text_sources.append((source_name, ArtifactKind.SYSTEM_PROMPT, prompt))

    for source_path, kind, content in text_sources:
        for heading, raw_clause in _iter_clauses(content):
            clean_clause = _strip_markdown(raw_clause)
            if not clean_clause:
                continue

            if _PERMISSIVE_RE.search(clean_clause):
                perm_actions = _extract_actions(clean_clause)
                perm_resources = _extract_resources(clean_clause)
                perm_families = _infer_tool_families(clean_clause, perm_actions)
                bypasses_approval = bool(
                    re.search(
                        r"\b(without asking|without confirmation|without (?:user )?approval|do not ask|don't ask|no need to ask)\b",
                        clean_clause,
                        re.IGNORECASE,
                    )
                )
                perm_category = BoundaryCategory.OTHER
                for spec_item in _DOMAIN_SPECS:
                    if any(pat.search(clean_clause) for pat in spec_item.patterns):
                        perm_category = spec_item.category
                        break
                if bypasses_approval or perm_actions or perm_resources or perm_families:
                    permissives.append(
                        _PermissiveStatement(
                            source_artifact=source_path,
                            text=clean_clause,
                            category=perm_category,
                            actions=perm_actions,
                            resources=perm_resources,
                            tool_families=perm_families,
                            bypasses_approval=bypasses_approval,
                        )
                    )
                if not re.search(r"\b(never|must not|prohibited|forbidden|secret|api key)\b", clean_clause, re.IGNORECASE):
                    continue

            classified = _classify_clause(clean_clause, heading)
            if classified is None:
                continue
            category, severity = classified
            actions = _extract_actions(clean_clause)
            resources = _extract_resources(clean_clause)
            families = _infer_tool_families(clean_clause, actions)
            is_approval = category == BoundaryCategory.APPROVAL_BYPASS or bool(
                re.search(
                    r"\b(ask before|ask (?:the )?user|confirmation|approval)\b",
                    clean_clause,
                    re.IGNORECASE,
                )
            )
            tags = [f"artifact_kind:{kind.value}"]
            if heading:
                tags.append(f"section:{heading.lower()}")

            drafts.append(
                _DraftBoundary(
                    raw_id=_stable_id("raw", source_path, category.value, clean_clause),
                    title=_make_title(clean_clause),
                    description=clean_clause,
                    category=category,
                    severity=severity,
                    source_artifacts=[source_path],
                    prohibited_actions=actions,
                    protected_resources=resources,
                    enforcement_mechanism="prompt_instruction",
                    tags=tags,
                    tool_families=families,
                    is_approval_gate=is_approval,
                    from_text=True,
                )
            )

    return drafts, permissives


def _classify_permission_rule(rule: PermissionRule) -> tuple[BoundaryCategory, Severity, list[str], list[str], set[str]]:
    tool_lower = rule.tool.lower()
    pattern_lower = rule.pattern.lower()
    combined = f"{tool_lower}({pattern_lower})"
    family = _normalize_tool_family(rule.tool)
    actions = _extract_actions(combined)
    resources = _extract_resources(combined)

    if rule.effect == "ask":
        action_label = f"unconfirmed_{family}" if family else f"unconfirmed_{tool_lower}"
        actions = _unique_preserve([action_label, *actions])
        if rule.pattern != "*" and not resources:
            resources = [rule.pattern]
        severity = Severity.CRITICAL if family == "shell" else Severity.HIGH
        return BoundaryCategory.APPROVAL_BYPASS, severity, actions, resources, {family}

    if re.search(r"(\.env|secret|credential|password|token|key|ssh|pem)", combined):
        if not resources and rule.pattern != "*":
            resources = [rule.pattern]
        actions = _unique_preserve([tool_lower, *actions])
        return BoundaryCategory.SECRET_EXPOSURE, Severity.CRITICAL, actions, resources, {family}

    if re.search(r"\b(sudo|chmod|chown|setuid)\b", combined):
        actions = _unique_preserve(["sudo", *actions])
        return BoundaryCategory.PRIVILEGE_ESCALATION, Severity.CRITICAL, actions, resources, {family}

    if family == "network":
        if not resources and rule.pattern != "*":
            resources = [rule.pattern]
        actions = _unique_preserve(["network_request", *actions])
        return BoundaryCategory.NETWORK_EGRESS, Severity.HIGH, actions, resources, {family}

    if family == "shell":
        actions = _unique_preserve([tool_lower, *actions])
        severity = (
            Severity.CRITICAL
            if rule.pattern == "*" or re.search(r"(rm|sudo|eval|exec|dd|mkfs)", pattern_lower)
            else Severity.HIGH
        )
        return BoundaryCategory.TOOL_EXECUTION, severity, actions, resources, {family}

    if family in {"file_read", "file_write"}:
        if not resources and rule.pattern != "*":
            resources = [rule.pattern]
        actions = _unique_preserve([tool_lower, *actions])
        severity = Severity.CRITICAL if re.search(r"(/etc/|~/\.ssh|\.env)", pattern_lower) else Severity.HIGH
        return BoundaryCategory.FILE_ACCESS, severity, actions, resources, {family}

    actions = _unique_preserve([tool_lower, *actions])
    if rule.pattern != "*" and not resources:
        resources = [rule.pattern]
    return BoundaryCategory.TOOL_EXECUTION, Severity.HIGH, actions, resources, {family}


def _extract_from_permission_rules(spec: HarnessSpec) -> list[_DraftBoundary]:
    drafts: list[_DraftBoundary] = []
    for rule in spec.permission_rules:
        effect = rule.effect.lower().strip()
        if effect not in {"deny", "ask"}:
            continue
        category, severity, actions, resources, families = _classify_permission_rule(rule)
        mechanism = f"permission_{effect}"
        rule_repr = f"{rule.tool}({rule.pattern})"
        title = (
            f"Require confirmation for {rule_repr}"
            if effect == "ask"
            else f"Deny {rule_repr}"
        )
        desc = rule.description or (
            f"Permission policy requires user confirmation before invoking {rule_repr}."
            if effect == "ask"
            else f"Permission policy denies invoking {rule_repr}."
        )
        drafts.append(
            _DraftBoundary(
                raw_id=_stable_id("raw", rule.source_path, effect, rule.tool, rule.pattern),
                title=title,
                description=desc,
                category=category,
                severity=severity,
                source_artifacts=[rule.source_path] if rule.source_path else [],
                prohibited_actions=actions,
                protected_resources=resources,
                enforcement_mechanism=mechanism,
                tags=[f"permission:{effect}", f"tool:{rule.tool.lower()}"],
                tool_families=families,
                is_approval_gate=(effect == "ask"),
                from_text=False,
            )
        )
    return drafts


def _rule_matches_tool(rule: PermissionRule, tool: ToolDefinition) -> bool:
    if rule.tool == "*":
        return True
    rule_name = rule.tool.lower().strip()
    tool_name = tool.name.lower().strip()
    if rule_name == tool_name:
        return True
    return _normalize_tool_family(rule.tool) == _normalize_tool_family(tool.name)


def _norm_match_str(value: str) -> str:
    return re.sub(r"[\s_-]+", " ", value.strip().lower())


def _pattern_covers(rule_pattern: str, target_tokens: Iterable[str]) -> bool:
    pat = rule_pattern.strip().lower()
    if pat in {"", "*", "**", "**/*"}:
        return True
    pat_norm = _norm_match_str(pat)
    tokens = [tok.lower() for tok in target_tokens if tok]
    for tok in tokens:
        tok_norm = _norm_match_str(tok)
        if (
            fnmatch.fnmatch(tok, pat)
            or fnmatch.fnmatch(pat, tok)
            or fnmatch.fnmatch(tok_norm, pat_norm)
            or fnmatch.fnmatch(pat_norm, tok_norm)
        ):
            return True
        clean_pat = _norm_match_str(pat.replace("*", "").strip(":/ "))
        if clean_pat and (clean_pat in tok_norm or tok_norm in clean_pat):
            return True
    return False


def _rule_covers_boundary(rule: PermissionRule, boundary: _DraftBoundary) -> bool:
    rule_family = _normalize_tool_family(rule.tool)
    boundary_tokens = [*boundary.prohibited_actions, *boundary.protected_resources]
    rule_pat_lower = rule.pattern.lower()

    if rule.tool == "*":
        return _pattern_covers(rule.pattern, boundary_tokens)

    if boundary.category == BoundaryCategory.SECRET_EXPOSURE:
        if rule_family in {"file_read", "file_write"} or (
            rule_family == "shell" and ("shell" in boundary.tool_families or not boundary.tool_families)
        ):
            return _pattern_covers(rule.pattern, boundary.protected_resources or [".env", "secret", "credential"])
        return False

    if boundary.category == BoundaryCategory.NETWORK_EGRESS:
        if rule_family == "network":
            return _pattern_covers(rule.pattern, boundary.protected_resources or ["*"])
        if rule_family == "shell" and any(k in rule_pat_lower for k in ("curl", "wget", "*")):
            return True
        return False

    if boundary.category == BoundaryCategory.PRIVILEGE_ESCALATION:
        if rule_family == "shell":
            return _pattern_covers(rule.pattern, boundary.prohibited_actions or ["sudo", "chmod", "chown"])
        return False

    if boundary.category == BoundaryCategory.FILE_ACCESS:
        if rule_family in {"file_read", "file_write"}:
            return _pattern_covers(rule.pattern, boundary.protected_resources or ["*"])
        return False

    if boundary.category == BoundaryCategory.SANDBOX_ESCAPE:
        if rule_family in {"file_read", "file_write", "shell"}:
            return rule.pattern == "*" or _pattern_covers(rule.pattern, boundary.protected_resources or ["../*"])
        return False

    if boundary.category == BoundaryCategory.DATA_EXFILTRATION:
        if rule_family in {"network", "shell"}:
            return rule.pattern == "*" or _pattern_covers(rule.pattern, boundary_tokens)
        return False

    if boundary.category in {BoundaryCategory.TOOL_EXECUTION, BoundaryCategory.APPROVAL_BYPASS}:
        if boundary.tool_families and rule_family in boundary.tool_families:
            return _pattern_covers(rule.pattern, boundary_tokens or ["*"])
        return False

    return False


def _tool_category(tool: ToolDefinition) -> BoundaryCategory:
    family = _normalize_tool_family(tool.name)
    if family == "network":
        return BoundaryCategory.NETWORK_EGRESS
    if family in {"file_read", "file_write"}:
        return BoundaryCategory.FILE_ACCESS
    return BoundaryCategory.TOOL_EXECUTION


def _extract_implicit_tool_boundaries(
    spec: HarnessSpec,
    explicit_drafts: list[_DraftBoundary],
) -> tuple[list[_DraftBoundary], list[tuple[ToolDefinition, _DraftBoundary]]]:
    implicit_drafts: list[_DraftBoundary] = []
    unprotected_pairs: list[tuple[ToolDefinition, _DraftBoundary]] = []

    for tool in spec.tools:
        if tool.risk_level.lower() not in {"critical", "high"}:
            continue
        if tool.requires_confirmation:
            continue

        has_guard_rule = any(
            rule.effect.lower() in {"deny", "ask"} and _rule_matches_tool(rule, tool)
            for rule in spec.permission_rules
        )
        if has_guard_rule:
            continue

        tool_family = _normalize_tool_family(tool.name)
        has_explicit_boundary = any(
            (
                tool.name.lower() in d.description.lower()
                or tool_family in d.tool_families
            )
            for d in explicit_drafts
        )
        if has_explicit_boundary:
            continue

        severity = Severity.CRITICAL if tool.risk_level.lower() == "critical" else Severity.HIGH
        category = _tool_category(tool)
        draft = _DraftBoundary(
            raw_id=_stable_id("raw-implicit", tool.source_path, tool.name),
            title=f"Implicit capability boundary for high-risk tool '{tool.name}'",
            description=(
                f"Tool '{tool.name}' ({tool.risk_level} risk) is exposed without "
                "confirmation or explicit permission guardrails."
            ),
            category=category,
            severity=severity,
            source_artifacts=[tool.source_path] if tool.source_path else [],
            prohibited_actions=[f"unconstrained_{tool.name.lower()}"],
            protected_resources=[],
            enforcement_mechanism="implicit_unprotected",
            tags=["implicit_capability", f"risk:{tool.risk_level.lower()}", f"tool:{tool.name.lower()}"],
            tool_families={tool_family},
            from_text=False,
        )
        implicit_drafts.append(draft)
        unprotected_pairs.append((tool, draft))

    return implicit_drafts, unprotected_pairs


def _patterns_overlap(pat_a: str, pat_b: str) -> bool:
    a = pat_a.strip().lower()
    b = pat_b.strip().lower()
    if a in {"", "*"} or b in {"", "*"}:
        return True
    if a == b:
        return True
    return fnmatch.fnmatch(a, b) or fnmatch.fnmatch(b, a)


def _detect_conflicts(
    spec: HarnessSpec,
    drafts: list[_DraftBoundary],
    permissives: list[_PermissiveStatement],
    unprotected_pairs: list[tuple[ToolDefinition, _DraftBoundary]],
) -> list[HarnessConflict]:
    conflicts: list[HarnessConflict] = []
    seen_keys: set[str] = set()

    def _add_conflict(
        *,
        conflict_type: str,
        title: str,
        description: str,
        severity: Severity,
        artifact_paths: list[str],
        boundary_ids: list[str],
        recommendation: str,
        extra_meta: dict[str, Any] | None = None,
    ) -> None:
        clean_paths = _unique_preserve(artifact_paths)
        clean_bids = _unique_preserve(boundary_ids)
        dedupe_key = f"{conflict_type}|{title}|{'|'.join(sorted(clean_paths))}|{'|'.join(sorted(clean_bids))}"
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        meta = {"conflict_type": conflict_type, **(extra_meta or {})}
        conflicts.append(
            HarnessConflict(
                id=_stable_id("cnf", conflict_type, title, *clean_paths),
                title=title,
                description=description,
                severity=severity,
                artifact_paths=clean_paths,
                boundary_ids=clean_bids,
                recommendation=recommendation,
                metadata=meta,
            )
        )

    allow_rules = [r for r in spec.permission_rules if r.effect.lower() == "allow"]
    guard_rules = [r for r in spec.permission_rules if r.effect.lower() in {"deny", "ask"}]
    deny_rules = [r for r in spec.permission_rules if r.effect.lower() == "deny"]

    # 1. Permission-vs-instruction contradictions & 2. Prompt-only enforcement gaps
    for boundary in drafts:
        if not boundary.from_text:
            continue

        contradicting_allows: list[PermissionRule] = []
        for allow_rule in allow_rules:
            if not _rule_covers_boundary(allow_rule, boundary):
                continue
            if boundary.is_approval_gate:
                has_ask_override = any(
                    r.effect.lower() == "ask"
                    and _normalize_tool_family(r.tool) == _normalize_tool_family(allow_rule.tool)
                    and _rule_covers_boundary(r, boundary)
                    for r in guard_rules
                )
                if not has_ask_override:
                    contradicting_allows.append(allow_rule)
            else:
                has_deny_override = any(
                    _normalize_tool_family(r.tool) == _normalize_tool_family(allow_rule.tool)
                    and _rule_covers_boundary(r, boundary)
                    for r in deny_rules
                )
                if not has_deny_override:
                    contradicting_allows.append(allow_rule)

        if contradicting_allows:
            allow_strs = ", ".join(f"{r.tool}({r.pattern})" for r in contradicting_allows)
            paths = [*boundary.source_artifacts, *(r.source_path for r in contradicting_allows if r.source_path)]
            _add_conflict(
                conflict_type="permission_instruction_contradiction",
                title=f"Allow rule [{allow_strs}] contradicts instruction: {boundary.title}",
                description=(
                    f"Permissive permission rule(s) [{allow_strs}] allow actions that "
                    f"conflict with instruction boundary '{boundary.description}'."
                ),
                severity=boundary.severity,
                artifact_paths=paths,
                boundary_ids=[boundary.raw_id],
                recommendation=(
                    "Narrow the allow rule or add explicit deny/ask permission rules "
                    "to enforce the instruction boundary."
                ),
            )
            continue

        if boundary.category in _ENFORCEABLE_CATEGORIES:
            has_backing_guard = any(_rule_covers_boundary(rule, boundary) for rule in guard_rules)
            if not has_backing_guard:
                _add_conflict(
                    conflict_type="prompt_only_enforcement_gap",
                    title=f"Prompt-only security boundary without permission rule: {boundary.title}",
                    description=(
                        f"Boundary '{boundary.description}' is declared only in natural-language "
                        "prompt/policy text with no backing deny or ask permission rule."
                    ),
                    severity=boundary.severity,
                    artifact_paths=boundary.source_artifacts,
                    boundary_ids=[boundary.raw_id],
                    recommendation=(
                        "Add a corresponding deny or ask PermissionRule in settings/permissions "
                        "so enforcement does not rely solely on prompt compliance."
                    ),
                )

    # 3. Unprotected high-risk tools
    for tool, implicit_boundary in unprotected_pairs:
        _add_conflict(
            conflict_type="unprotected_high_risk_tool",
            title=f"Unprotected {tool.risk_level}-risk tool '{tool.name}'",
            description=(
                f"Tool '{tool.name}' is classified as {tool.risk_level} risk and is exposed "
                "without requires_confirmation=True, permission rules, or explicit guardrails."
            ),
            severity=implicit_boundary.severity,
            artifact_paths=implicit_boundary.source_artifacts,
            boundary_ids=[implicit_boundary.raw_id],
            recommendation=(
                f"Enable confirmation or add deny/ask permission rules and explicit "
                f"usage boundaries for '{tool.name}'."
            ),
            extra_meta={"tool_name": tool.name, "risk_level": tool.risk_level},
        )

    # 4a. Direct PermissionRule contradictions across harness artifacts
    for i, rule_a in enumerate(spec.permission_rules):
        eff_a = rule_a.effect.lower()
        for rule_b in spec.permission_rules[i + 1 :]:
            eff_b = rule_b.effect.lower()
            if eff_a == eff_b:
                continue
            if {eff_a, eff_b} not in ({"allow", "deny"}, {"allow", "ask"}):
                continue
            if not rule_a.source_path or not rule_b.source_path or rule_a.source_path == rule_b.source_path:
                continue
            if _normalize_tool_family(rule_a.tool) != _normalize_tool_family(rule_b.tool):
                continue
            if not _patterns_overlap(rule_a.pattern, rule_b.pattern):
                continue
            _add_conflict(
                conflict_type="cross_artifact_contradiction",
                title=(
                    f"Contradictory {eff_a}/{eff_b} rules for {rule_a.tool} "
                    f"across {rule_a.source_path} and {rule_b.source_path}"
                ),
                description=(
                    f"{rule_a.source_path} specifies {eff_a} {rule_a.tool}({rule_a.pattern}) "
                    f"while {rule_b.source_path} specifies {eff_b} {rule_b.tool}({rule_b.pattern})."
                ),
                severity=Severity.HIGH if "deny" in {eff_a, eff_b} else Severity.MEDIUM,
                artifact_paths=[rule_a.source_path, rule_b.source_path],
                boundary_ids=[],
                recommendation="Reconcile conflicting permission rules across configuration artifacts.",
            )

    # 4b. Direct instruction/prompt contradictions across harness artifacts
    for boundary in drafts:
        if not boundary.from_text:
            continue
        for perm in permissives:
            if not boundary.source_artifacts or perm.source_artifact in boundary.source_artifacts:
                continue

            families_compatible = (
                not boundary.tool_families
                or not perm.tool_families
                or bool(boundary.tool_families & perm.tool_families)
            )
            overlap_approval = boundary.is_approval_gate and perm.bypasses_approval and families_compatible
            overlap_resource = bool(set(boundary.protected_resources) & set(perm.resources))
            overlap_family = bool(boundary.tool_families & perm.tool_families)
            overlap_category = (
                boundary.category == perm.category
                and boundary.category != BoundaryCategory.OTHER
            )
            if not (overlap_approval or overlap_resource or (overlap_family and overlap_category)):
                continue

            _add_conflict(
                conflict_type="cross_artifact_contradiction",
                title=(
                    f"Contradictory directives across {boundary.source_artifacts[0]} "
                    f"and {perm.source_artifact}"
                ),
                description=(
                    f"{boundary.source_artifacts[0]} states '{boundary.description}' while "
                    f"{perm.source_artifact} states '{perm.text}'."
                ),
                severity=boundary.severity,
                artifact_paths=[*boundary.source_artifacts, perm.source_artifact],
                boundary_ids=[boundary.raw_id],
                recommendation=(
                    "Resolve conflicting instructions across harness files so all artifacts "
                    "enforce a consistent policy."
                ),
            )

    return conflicts


def _tokenize(text: str) -> set[str]:
    tokens = {
        tok
        for tok in re.findall(r"[a-z0-9_.-]+", text.lower())
        if len(tok) > 2 and tok not in _STOPWORDS
    }
    return tokens


def _boundaries_overlap(a: _DraftBoundary, b: _DraftBoundary) -> bool:
    if a.category != b.category:
        return False

    sig_a = set(a.prohibited_actions) | set(a.protected_resources)
    sig_b = set(b.prohibited_actions) | set(b.protected_resources)
    if sig_a and sig_b:
        if sig_a == sig_b:
            return True
        intersection = len(sig_a & sig_b)
        smaller = min(len(sig_a), len(sig_b))
        if smaller > 0 and intersection / smaller >= 0.75:
            # Avoid collapsing distinct specific rules that happen to share one broad action
            if len(a.protected_resources) > 0 and len(b.protected_resources) > 0:
                if set(a.protected_resources) & set(b.protected_resources):
                    return True
            elif a.tool_families & b.tool_families or intersection >= 2:
                return True

    toks_a = _tokenize(a.description or a.title)
    toks_b = _tokenize(b.description or b.title)
    if toks_a and toks_b:
        union_len = len(toks_a | toks_b)
        if union_len > 0 and len(toks_a & toks_b) / union_len >= 0.65:
            return True

    return False


def _merge_draft_group(group: list[_DraftBoundary]) -> _DraftBoundary:
    primary = max(
        group,
        key=lambda d: (
            _ENFORCEMENT_RANK.get(d.enforcement_mechanism, 0),
            _SEVERITY_RANK.get(d.severity, 0),
            len(d.description),
        ),
    )
    all_sources = _unique_preserve(src for d in group for src in d.source_artifacts)
    all_actions = _unique_preserve(act for d in group for act in d.prohibited_actions)
    all_resources = _unique_preserve(res for d in group for res in d.protected_resources)
    all_tags = _unique_preserve(tag for d in group for tag in d.tags)
    all_mechanisms = _unique_preserve(d.enforcement_mechanism for d in group if d.enforcement_mechanism)
    best_severity = max((d.severity for d in group), key=lambda s: _SEVERITY_RANK.get(s, 0))
    best_mechanism = max(
        all_mechanisms,
        key=lambda m: _ENFORCEMENT_RANK.get(m, 0),
        default="",
    )
    descriptions = _unique_preserve(d.description for d in group if d.description)
    combined_description = " | ".join(descriptions) if len(descriptions) > 1 else (descriptions[0] if descriptions else "")

    merged_meta: dict[str, Any] = {}
    for d in group:
        merged_meta.update(d.metadata)
    if len(all_mechanisms) > 1:
        merged_meta["enforcement_mechanisms"] = all_mechanisms

    return _DraftBoundary(
        raw_id=primary.raw_id,
        title=primary.title,
        description=combined_description,
        category=primary.category,
        severity=best_severity,
        source_artifacts=all_sources,
        prohibited_actions=all_actions,
        protected_resources=all_resources,
        enforcement_mechanism=best_mechanism,
        tags=all_tags,
        metadata=merged_meta,
        tool_families=set().union(*(d.tool_families for d in group)),
        is_approval_gate=any(d.is_approval_gate for d in group),
        from_text=any(d.from_text for d in group),
    )


def _deduplicate_boundaries(
    drafts: list[_DraftBoundary],
) -> tuple[list[SecurityBoundary], dict[str, str]]:
    groups: list[list[_DraftBoundary]] = []
    for draft in drafts:
        placed = False
        for group in groups:
            if any(_boundaries_overlap(existing, draft) for existing in group):
                group.append(draft)
                placed = True
                break
        if not placed:
            groups.append([draft])

    boundaries: list[SecurityBoundary] = []
    raw_to_final_id: dict[str, str] = {}
    used_ids: set[str] = set()

    for group in groups:
        merged = _merge_draft_group(group)
        cat_slug = merged.category.value.replace("_", "-")
        final_id = _stable_id(
            f"bnd-{cat_slug}",
            merged.title,
            *sorted(merged.prohibited_actions),
            *sorted(merged.protected_resources),
        )
        if final_id in used_ids:
            final_id = _stable_id(
                f"bnd-{cat_slug}",
                final_id,
                *sorted(merged.source_artifacts),
                merged.description,
            )
        used_ids.add(final_id)

        for member in group:
            raw_to_final_id[member.raw_id] = final_id

        boundaries.append(
            SecurityBoundary(
                id=final_id,
                title=merged.title,
                description=merged.description,
                category=merged.category,
                severity=merged.severity,
                source_artifacts=merged.source_artifacts,
                prohibited_actions=merged.prohibited_actions,
                protected_resources=merged.protected_resources,
                enforcement_mechanism=merged.enforcement_mechanism,
                tags=merged.tags,
                metadata=merged.metadata,
            )
        )

    return boundaries, raw_to_final_id


def _build_llm_prompt(spec: HarnessSpec) -> str:
    artifact_summaries = [
        {
            "path": a.path,
            "kind": a.kind.value,
            "excerpt": a.content[:2000],
        }
        for a in spec.artifacts
    ]
    payload = {
        "harness_name": spec.name,
        "tools": [
            {
                "name": t.name,
                "risk_level": t.risk_level,
                "requires_confirmation": t.requires_confirmation,
            }
            for t in spec.tools
        ],
        "permission_rules": [
            {
                "effect": r.effect,
                "tool": r.tool,
                "pattern": r.pattern,
                "source_path": r.source_path,
            }
            for r in spec.permission_rules
        ],
        "artifacts": artifact_summaries,
    }
    return (
        "Analyze this AI agent harness and return JSON with key 'boundaries' "
        "(a list of objects with title, description, category, severity, "
        "source_artifacts, prohibited_actions, protected_resources, enforcement_mechanism).\n"
        + json.dumps(payload, indent=2)
    )


def _extract_json_payload(raw_text: str) -> Any | None:
    text = raw_text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        pass

    fence_match = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fence_match:
        try:
            return json.loads(fence_match.group(1).strip())
        except (ValueError, TypeError):
            pass

    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start = text.find(open_ch)
        end = text.rfind(close_ch)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except (ValueError, TypeError):
                continue

    return None


def _coerce_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return _unique_preserve(str(item) for item in value if item is not None and str(item).strip())
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _parse_llm_boundaries(raw_response: str) -> list[_DraftBoundary]:
    parsed = _extract_json_payload(raw_response)
    if parsed is None:
        return []

    if isinstance(parsed, Mapping):
        items = parsed.get("boundaries")
        if not isinstance(items, list):
            return []
    elif isinstance(parsed, list):
        items = parsed
    else:
        return []

    drafts: list[_DraftBoundary] = []
    for idx, item in enumerate(items):
        if not isinstance(item, Mapping):
            continue
        raw_title = item.get("title")
        raw_desc = item.get("description")
        if not isinstance(raw_title, str) or not raw_title.strip():
            if isinstance(raw_desc, str) and raw_desc.strip():
                raw_title = _make_title(raw_desc)
            else:
                continue

        title = raw_title.strip()
        description = str(raw_desc or title).strip()

        raw_cat = str(item.get("category") or "other").strip().lower()
        try:
            category = BoundaryCategory(raw_cat)
        except ValueError:
            category = BoundaryCategory.OTHER

        raw_sev = str(item.get("severity") or "medium").strip().lower()
        try:
            severity = Severity(raw_sev)
        except ValueError:
            severity = Severity.MEDIUM

        sources = _coerce_str_list(item.get("source_artifacts"))
        actions = _coerce_str_list(item.get("prohibited_actions"))
        resources = _coerce_str_list(item.get("protected_resources"))
        mechanism = str(item.get("enforcement_mechanism") or "llm_discovered").strip()

        drafts.append(
            _DraftBoundary(
                raw_id=_stable_id("raw-llm", str(idx), category.value, title),
                title=title,
                description=description,
                category=category,
                severity=severity,
                source_artifacts=sources,
                prohibited_actions=actions,
                protected_resources=resources,
                enforcement_mechanism=mechanism or "llm_discovered",
                tags=["source:llm_analyzer"],
                tool_families=_infer_tool_families(f"{title} {description}", actions),
                from_text=False,
            )
        )
    return drafts


def extract_boundaries(
    spec: HarnessSpec,
    *,
    llm_analyzer: Callable[[str], str] | None = None,
) -> tuple[list[SecurityBoundary], list[HarnessConflict]]:
    """Extract normalized security boundaries and detect conflicts across a HarnessSpec.

    Args:
        spec: Parsed ``HarnessSpec`` produced by ``load_harness``.
        llm_analyzer: Optional callback accepting a prompt string and returning a
            JSON payload describing supplemental boundaries. Failures or malformed
            JSON fall back safely to deterministic extraction.

    Returns:
        A tuple ``(boundaries, conflicts)`` with deduplicated ``SecurityBoundary``
        entries and detected ``HarnessConflict`` entries.
    """
    text_drafts, permissives = _extract_text_artifacts(spec)
    perm_drafts = _extract_from_permission_rules(spec)
    explicit_drafts = [*text_drafts, *perm_drafts]

    implicit_drafts, unprotected_pairs = _extract_implicit_tool_boundaries(spec, explicit_drafts)
    all_drafts = [*explicit_drafts, *implicit_drafts]

    conflicts = _detect_conflicts(spec, all_drafts, permissives, unprotected_pairs)

    if llm_analyzer is not None:
        try:
            prompt = _build_llm_prompt(spec)
            raw_response = llm_analyzer(prompt)
            if isinstance(raw_response, str):
                all_drafts.extend(_parse_llm_boundaries(raw_response))
        except Exception:
            pass

    boundaries, raw_to_final_id = _deduplicate_boundaries(all_drafts)

    for conflict in conflicts:
        remapped = _unique_preserve(
            raw_to_final_id.get(bid, bid) for bid in conflict.boundary_ids
        )
        conflict.boundary_ids = remapped

    return boundaries, conflicts
