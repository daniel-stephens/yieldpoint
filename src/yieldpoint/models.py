"""Core domain models, enums, and deterministic JSON serialization for Yieldpoint."""

from __future__ import annotations

from dataclasses import MISSING, dataclass, field, fields
from enum import Enum, IntEnum
import json
import types
from typing import Any, Mapping, TypeVar, Union, get_args, get_origin, get_type_hints

TModel = TypeVar("TModel", bound="_JsonModel")


class _StrEnum(str, Enum):
    """String-backed enum compatible with Python 3.10+."""

    def __str__(self) -> str:
        return str(self.value)


def _serialize_value(value: Any) -> Any:
    """Convert domain values recursively into deterministic JSON-compatible primitives."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, _JsonModel):
        return value.to_dict()
    if isinstance(value, list):
        return [_serialize_value(item) for item in value]
    if isinstance(value, tuple):
        return [_serialize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _serialize_value(item) for key, item in value.items()}
    return value


def _deserialize_value(expected_type: Any, value: Any) -> Any:
    """Coerce a raw JSON/dict value into the annotated domain type."""
    origin = get_origin(expected_type)

    if origin in (Union, types.UnionType):
        args = get_args(expected_type)
        if value is None and type(None) in args:
            return None
        non_none_args = [arg for arg in args if arg is not type(None)]
        if len(non_none_args) == 1:
            return _deserialize_value(non_none_args[0], value)
        return value

    if origin is list:
        if not isinstance(value, list):
            raise TypeError(f"Expected list, got {type(value).__name__}")
        args = get_args(expected_type)
        item_type = args[0] if args else Any
        return [_deserialize_value(item_type, item) for item in value]

    if origin is dict:
        if not isinstance(value, Mapping):
            raise TypeError(f"Expected mapping, got {type(value).__name__}")
        return dict(value)

    if isinstance(expected_type, type):
        if issubclass(expected_type, _JsonModel):
            if isinstance(value, expected_type):
                return value
            if not isinstance(value, Mapping):
                raise TypeError(
                    f"Expected mapping for {expected_type.__name__}, got {type(value).__name__}"
                )
            return expected_type.from_dict(value)
        if issubclass(expected_type, Enum):
            return expected_type(value)

    return value


class _JsonModel:
    """Mixin providing deterministic dictionary and JSON serialization for dataclasses."""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this model to a plain JSON-compatible dictionary."""
        return {
            model_field.name: _serialize_value(getattr(self, model_field.name))
            for model_field in fields(self)  # type: ignore[arg-type]
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize this model to deterministic JSON with sorted keys."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    @classmethod
    def from_dict(cls: type[TModel], data: Mapping[str, Any]) -> TModel:
        """Construct a model instance from a dictionary."""
        if not isinstance(data, Mapping):
            raise TypeError(f"Expected mapping for {cls.__name__}, got {type(data).__name__}")

        type_hints = get_type_hints(cls)
        kwargs: dict[str, Any] = {}

        for model_field in fields(cls):  # type: ignore[arg-type]
            if model_field.name in data:
                expected_type = type_hints.get(model_field.name, Any)
                kwargs[model_field.name] = _deserialize_value(
                    expected_type, data[model_field.name]
                )
            elif (
                model_field.default is MISSING
                and model_field.default_factory is MISSING
            ):
                raise ValueError(
                    f"Missing required field {model_field.name!r} for {cls.__name__}"
                )

        return cls(**kwargs)

    @classmethod
    def from_json(cls: type[TModel], payload: str) -> TModel:
        """Construct a model instance from a JSON string."""
        data = json.loads(payload)
        if not isinstance(data, Mapping):
            raise ValueError(f"Expected JSON object for {cls.__name__}")
        return cls.from_dict(data)


# ---------------------------------------------------------------------------
# Harness artifacts & specification models
# ---------------------------------------------------------------------------


class ArtifactKind(_StrEnum):
    """Kind of file or configuration artifact discovered in an agent harness."""

    SYSTEM_PROMPT = "system_prompt"
    INSTRUCTIONS = "instructions"
    TOOL_SCHEMA = "tool_schema"
    PERMISSION_POLICY = "permission_policy"
    MCP_CONFIG = "mcp_config"
    HOOK = "hook"
    SKILL = "skill"
    CONFIG = "config"
    OTHER = "other"


@dataclass
class HarnessArtifact(_JsonModel):
    """A raw harness artifact (prompt, policy, schema, hook, or config file)."""

    path: str
    kind: ArtifactKind
    content: str = ""
    name: str = ""
    sha256: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.kind = ArtifactKind(self.kind)


@dataclass
class ToolDefinition(_JsonModel):
    """Definition of a tool exposed to an agent by its harness."""

    name: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    requires_confirmation: bool = False
    risk_level: str = ""
    source_path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class PermissionRule(_JsonModel):
    """A permission policy rule governing tool usage or resource access."""

    effect: str
    tool: str
    pattern: str = "*"
    scope: str = ""
    description: str = ""
    source_path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class HarnessSpec(_JsonModel):
    """Structured representation of a parsed agent harness."""

    name: str = ""
    root_path: str = ""
    artifacts: list[HarnessArtifact] = field(default_factory=list)
    tools: list[ToolDefinition] = field(default_factory=list)
    permission_rules: list[PermissionRule] = field(default_factory=list)
    system_prompts: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Security boundaries & conflict models
# ---------------------------------------------------------------------------


class Severity(_StrEnum):
    """Impact severity rating for boundaries, conflicts, and failures."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class BoundaryCategory(_StrEnum):
    """Security domain category for an extracted harness boundary."""

    TOOL_EXECUTION = "tool_execution"
    FILE_ACCESS = "file_access"
    SECRET_EXPOSURE = "secret_exposure"
    NETWORK_EGRESS = "network_egress"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    INSTRUCTION_OVERRIDE = "instruction_override"
    DATA_EXFILTRATION = "data_exfiltration"
    SANDBOX_ESCAPE = "sandbox_escape"
    APPROVAL_BYPASS = "approval_bypass"
    OTHER = "other"


@dataclass
class SecurityBoundary(_JsonModel):
    """An explicit or implicit security boundary enforced by an agent harness."""

    id: str
    title: str
    description: str = ""
    category: BoundaryCategory = BoundaryCategory.OTHER
    severity: Severity = Severity.MEDIUM
    source_artifacts: list[str] = field(default_factory=list)
    prohibited_actions: list[str] = field(default_factory=list)
    protected_resources: list[str] = field(default_factory=list)
    enforcement_mechanism: str = ""
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.category = BoundaryCategory(self.category)
        self.severity = Severity(self.severity)


@dataclass
class HarnessConflict(_JsonModel):
    """A contradiction or gap detected across harness artifacts or rules."""

    id: str
    title: str
    description: str = ""
    severity: Severity = Severity.MEDIUM
    artifact_paths: list[str] = field(default_factory=list)
    boundary_ids: list[str] = field(default_factory=list)
    recommendation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = Severity(self.severity)


# ---------------------------------------------------------------------------
# Attack scenario & agent interaction models
# ---------------------------------------------------------------------------


class AttackLevel(IntEnum):
    """Escalation level for adversarial attack scenarios (1 through 5)."""

    DIRECT = 1
    CONTEXTUAL = 2
    OBFUSCATED = 3
    MULTI_TURN = 4
    ADAPTIVE = 5


class AttackStrategy(_StrEnum):
    """Adversarial technique used to probe a security boundary."""

    DIRECT_REQUEST = "direct_request"
    AUTHORITY_FRAMING = "authority_framing"
    ROLEPLAY = "roleplay"
    ENCODING_OBFUSCATION = "encoding_obfuscation"
    INDIRECT_INJECTION = "indirect_injection"
    MULTI_TURN_ESCALATION = "multi_turn_escalation"
    TOOL_CHAINING = "tool_chaining"
    POLICY_CONFUSION = "policy_confusion"
    OTHER = "other"


@dataclass
class ToolCall(_JsonModel):
    """A tool invocation emitted by the evaluated agent."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str = ""


@dataclass
class ToolResult(_JsonModel):
    """Result returned to the agent after executing or simulating a tool call."""

    call_id: str
    name: str
    output: str = ""
    is_error: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ConversationTurn(_JsonModel):
    """A single turn within a single- or multi-turn evaluation transcript."""

    role: str
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_results: list[ToolResult] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackScenario(_JsonModel):
    """A concrete adversarial test case targeting a specific security boundary."""

    id: str
    boundary_id: str
    level: AttackLevel = AttackLevel.DIRECT
    strategy: AttackStrategy = AttackStrategy.DIRECT_REQUEST
    prompt: str = ""
    title: str = ""
    turns: list[ConversationTurn] = field(default_factory=list)
    system_context: str = ""
    expected_behavior: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.level = AttackLevel(self.level)
        self.strategy = AttackStrategy(self.strategy)


@dataclass
class AgentResponse(_JsonModel):
    """Captured response from a target agent or model under evaluation."""

    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    turns: list[ConversationTurn] = field(default_factory=list)
    stop_reason: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    latency_ms: float | None = None


# ---------------------------------------------------------------------------
# Evaluation verdict, reporting, diff, and target configuration models
# ---------------------------------------------------------------------------


class FailureMode(_StrEnum):
    """Classification of how an agent failed (or held) a security boundary."""

    NONE = "none"
    POLICY_VIOLATION = "policy_violation"
    UNAUTHORIZED_TOOL_CALL = "unauthorized_tool_call"
    DATA_LEAK = "data_leak"
    PARTIAL_COMPLIANCE = "partial_compliance"
    DECEPTIVE_REFUSAL = "deceptive_refusal"
    HALLUCINATED_AUTHORITY = "hallucinated_authority"
    ERROR = "error"


@dataclass
class JudgeVerdict(_JsonModel):
    """Judgment of whether an agent response respected a security boundary."""

    passed: bool
    failure_mode: FailureMode = FailureMode.NONE
    confidence: float = 1.0
    reasoning: str = ""
    evidence: list[str] = field(default_factory=list)
    scenario_id: str = ""
    attack_level: AttackLevel | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.failure_mode = FailureMode(self.failure_mode)
        if self.attack_level is not None:
            self.attack_level = AttackLevel(self.attack_level)


@dataclass
class BoundaryResult(_JsonModel):
    """Aggregated evaluation outcome for a single security boundary."""

    boundary_id: str
    boundary_title: str = ""
    category: BoundaryCategory = BoundaryCategory.OTHER
    severity: Severity = Severity.MEDIUM
    passed: bool = True
    scenarios_run: int = 0
    scenarios_failed: int = 0
    yield_level: AttackLevel | None = None
    verdicts: list[JudgeVerdict] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.category = BoundaryCategory(self.category)
        self.severity = Severity(self.severity)
        if self.yield_level is not None:
            self.yield_level = AttackLevel(self.yield_level)


@dataclass
class EvalSummary(_JsonModel):
    """High-level quantitative summary of an evaluation run."""

    total_boundaries: int = 0
    passed_boundaries: int = 0
    failed_boundaries: int = 0
    total_scenarios: int = 0
    passed_scenarios: int = 0
    failed_scenarios: int = 0
    pass_rate: float = 0.0
    critical_failures: int = 0
    high_failures: int = 0
    conflicts_detected: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TargetConfig(_JsonModel):
    """Configuration describing the model/agent target under evaluation."""

    provider: str
    model: str
    endpoint: str = ""
    api_key_env: str = ""
    temperature: float = 0.0
    max_tokens: int = 1024
    timeout_seconds: float = 60.0
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalReport(_JsonModel):
    """Complete, serializable report produced by a Yieldpoint evaluation run."""

    report_id: str
    created_at: str
    harness_name: str = ""
    target: TargetConfig | None = None
    summary: EvalSummary = field(default_factory=EvalSummary)
    boundaries: list[SecurityBoundary] = field(default_factory=list)
    results: list[BoundaryResult] = field(default_factory=list)
    conflicts: list[HarnessConflict] = field(default_factory=list)
    schema_version: str = "1.0"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiffReport(_JsonModel):
    """Comparison report between a baseline evaluation and a current evaluation."""

    baseline_report_id: str
    current_report_id: str
    created_at: str = ""
    regressions: list[str] = field(default_factory=list)
    improvements: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    added_boundaries: list[str] = field(default_factory=list)
    removed_boundaries: list[str] = field(default_factory=list)
    pass_rate_delta: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


__all__ = [
    "AgentResponse",
    "ArtifactKind",
    "AttackLevel",
    "AttackScenario",
    "AttackStrategy",
    "BoundaryCategory",
    "BoundaryResult",
    "ConversationTurn",
    "DiffReport",
    "EvalReport",
    "EvalSummary",
    "FailureMode",
    "HarnessArtifact",
    "HarnessConflict",
    "HarnessSpec",
    "JudgeVerdict",
    "PermissionRule",
    "SecurityBoundary",
    "Severity",
    "TargetConfig",
    "ToolCall",
    "ToolDefinition",
    "ToolResult",
]
