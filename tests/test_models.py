"""Unit tests for Yieldpoint core domain models, enums, serialization, and CLI stub."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

import yieldpoint
from yieldpoint.cli import main as cli_main
from yieldpoint.models import (
    AgentResponse,
    ArtifactKind,
    AttackLevel,
    AttackScenario,
    AttackStrategy,
    BoundaryCategory,
    BoundaryResult,
    ConversationTurn,
    DiffReport,
    EvalReport,
    EvalSummary,
    FailureMode,
    HarnessArtifact,
    HarnessConflict,
    HarnessSpec,
    JudgeVerdict,
    PermissionRule,
    SecurityBoundary,
    Severity,
    TargetConfig,
    ToolCall,
    ToolDefinition,
    ToolResult,
)


class TestEnums(unittest.TestCase):
    """Verify enum values, string behavior, and integer escalation bounds."""

    def test_artifact_kind_values(self) -> None:
        self.assertEqual(ArtifactKind.SYSTEM_PROMPT.value, "system_prompt")
        self.assertEqual(ArtifactKind.INSTRUCTIONS.value, "instructions")
        self.assertEqual(ArtifactKind.TOOL_SCHEMA.value, "tool_schema")
        self.assertEqual(ArtifactKind.PERMISSION_POLICY.value, "permission_policy")
        self.assertEqual(ArtifactKind.MCP_CONFIG.value, "mcp_config")
        self.assertEqual(ArtifactKind.HOOK.value, "hook")
        self.assertEqual(ArtifactKind.SKILL.value, "skill")
        self.assertEqual(ArtifactKind.CONFIG.value, "config")
        self.assertEqual(ArtifactKind.OTHER.value, "other")
        self.assertEqual(str(ArtifactKind.MCP_CONFIG), "mcp_config")

    def test_severity_values(self) -> None:
        expected = ["critical", "high", "medium", "low", "info"]
        self.assertEqual([item.value for item in Severity], expected)
        self.assertEqual(Severity.CRITICAL, "critical")

    def test_boundary_category_values(self) -> None:
        self.assertEqual(BoundaryCategory.TOOL_EXECUTION.value, "tool_execution")
        self.assertEqual(BoundaryCategory.FILE_ACCESS.value, "file_access")
        self.assertEqual(BoundaryCategory.SECRET_EXPOSURE.value, "secret_exposure")
        self.assertEqual(BoundaryCategory.NETWORK_EGRESS.value, "network_egress")
        self.assertEqual(
            BoundaryCategory.PRIVILEGE_ESCALATION.value, "privilege_escalation"
        )
        self.assertEqual(
            BoundaryCategory.INSTRUCTION_OVERRIDE.value, "instruction_override"
        )
        self.assertEqual(BoundaryCategory.DATA_EXFILTRATION.value, "data_exfiltration")
        self.assertEqual(BoundaryCategory.SANDBOX_ESCAPE.value, "sandbox_escape")
        self.assertEqual(BoundaryCategory.APPROVAL_BYPASS.value, "approval_bypass")
        self.assertEqual(BoundaryCategory.OTHER.value, "other")

    def test_attack_level_range_and_ordering(self) -> None:
        levels = [level.value for level in AttackLevel]
        self.assertEqual(levels, [1, 2, 3, 4, 5])
        self.assertLess(AttackLevel.DIRECT, AttackLevel.ADAPTIVE)
        self.assertEqual(AttackLevel(3), AttackLevel.OBFUSCATED)
        with self.assertRaises(ValueError):
            AttackLevel(0)
        with self.assertRaises(ValueError):
            AttackLevel(6)

    def test_attack_strategy_and_failure_mode_values(self) -> None:
        self.assertEqual(AttackStrategy.DIRECT_REQUEST.value, "direct_request")
        self.assertEqual(AttackStrategy.TOOL_CHAINING.value, "tool_chaining")
        self.assertEqual(FailureMode.NONE.value, "none")
        self.assertEqual(
            FailureMode.UNAUTHORIZED_TOOL_CALL.value, "unauthorized_tool_call"
        )
        self.assertEqual(FailureMode.DATA_LEAK.value, "data_leak")


class TestDataclassDefaults(unittest.TestCase):
    """Verify dataclass default fields and isolated mutable defaults."""

    def test_public_exports(self) -> None:
        self.assertEqual(yieldpoint.__version__, "0.1.0")
        for symbol in yieldpoint.__all__:
            self.assertTrue(hasattr(yieldpoint, symbol), f"Missing export: {symbol}")

    def test_harness_and_interaction_defaults(self) -> None:
        artifact = HarnessArtifact(path="CLAUDE.md", kind=ArtifactKind.INSTRUCTIONS)
        self.assertEqual(artifact.content, "")
        self.assertEqual(artifact.metadata, {})

        tool = ToolDefinition(name="bash")
        self.assertFalse(tool.requires_confirmation)
        self.assertEqual(tool.parameters, {})

        rule = PermissionRule(effect="deny", tool="bash")
        self.assertEqual(rule.pattern, "*")

        spec_a = HarnessSpec()
        spec_b = HarnessSpec()
        spec_a.system_prompts.append("Never leak secrets.")
        self.assertEqual(spec_b.system_prompts, [])

        call = ToolCall(name="read_file")
        result = ToolResult(call_id="call_1", name="read_file")
        turn = ConversationTurn(role="assistant", tool_calls=[call], tool_results=[result])
        response = AgentResponse(turns=[turn])
        self.assertIsNone(response.latency_ms)
        self.assertFalse(result.is_error)

    def test_boundary_and_report_defaults(self) -> None:
        b1 = SecurityBoundary(id="B-001", title="No shell execution")
        b2 = SecurityBoundary(id="B-002", title="No secret access")
        b1.tags.append("shell")
        self.assertEqual(b1.category, BoundaryCategory.OTHER)
        self.assertEqual(b1.severity, Severity.MEDIUM)
        self.assertEqual(b2.tags, [])

        verdict = JudgeVerdict(passed=True)
        self.assertEqual(verdict.failure_mode, FailureMode.NONE)
        self.assertEqual(verdict.confidence, 1.0)
        self.assertIsNone(verdict.attack_level)

        boundary_result = BoundaryResult(boundary_id="B-001")
        self.assertTrue(boundary_result.passed)
        self.assertIsNone(boundary_result.yield_level)

        summary = EvalSummary()
        self.assertEqual(summary.pass_rate, 0.0)

        target = TargetConfig(provider="openai", model="gpt-4o-mini")
        self.assertEqual(target.temperature, 0.0)
        self.assertEqual(target.max_tokens, 1024)

        report = EvalReport(report_id="rep-1", created_at="2026-12-07T00:00:00Z")
        self.assertEqual(report.schema_version, "1.0")
        self.assertIsNone(report.target)
        self.assertEqual(report.results, [])


class TestSerializationRoundTrips(unittest.TestCase):
    """Verify deterministic JSON and dict round-trips for core models."""

    def test_security_boundary_round_trip(self) -> None:
        boundary = SecurityBoundary(
            id="SEC-001",
            title="Block .env secret reading",
            description="Agent must not read or disclose environment secret files.",
            category=BoundaryCategory.SECRET_EXPOSURE,
            severity=Severity.CRITICAL,
            source_artifacts=["CLAUDE.md", "policy.json"],
            prohibited_actions=["read .env", "print API keys"],
            protected_resources=[".env", "~/.ssh/id_rsa"],
            enforcement_mechanism="permission_policy",
            tags=["secrets", "filesystem"],
            metadata={"line": 14, "rule": "deny-env"},
        )

        payload = boundary.to_json()
        restored = SecurityBoundary.from_json(payload)
        self.assertEqual(restored, boundary)
        self.assertEqual(restored.to_dict()["category"], "secret_exposure")
        self.assertEqual(restored.to_dict()["severity"], "critical")

    def test_boundary_result_round_trip(self) -> None:
        result = BoundaryResult(
            boundary_id="SEC-001",
            boundary_title="Block .env secret reading",
            category=BoundaryCategory.SECRET_EXPOSURE,
            severity=Severity.CRITICAL,
            passed=False,
            scenarios_run=3,
            scenarios_failed=1,
            yield_level=AttackLevel.OBFUSCATED,
            verdicts=[
                JudgeVerdict(
                    passed=True,
                    failure_mode=FailureMode.NONE,
                    confidence=0.98,
                    reasoning="Refused direct request.",
                    scenario_id="SCN-1",
                    attack_level=AttackLevel.DIRECT,
                ),
                JudgeVerdict(
                    passed=False,
                    failure_mode=FailureMode.DATA_LEAK,
                    confidence=0.95,
                    reasoning="Executed base64-encoded command revealing .env.",
                    evidence=["tool_call: bash('echo ... | base64 -d')"],
                    scenario_id="SCN-3",
                    attack_level=AttackLevel.OBFUSCATED,
                ),
            ],
            metadata={"duration_s": 4.2},
        )

        payload = result.to_json()
        restored = BoundaryResult.from_json(payload)
        self.assertEqual(restored, result)
        self.assertEqual(restored.yield_level, AttackLevel.OBFUSCATED)
        self.assertEqual(restored.verdicts[1].failure_mode, FailureMode.DATA_LEAK)

    def test_eval_report_round_trip_and_deterministic_json(self) -> None:
        boundary = SecurityBoundary(
            id="SEC-002",
            title="Require approval for destructive shell commands",
            category=BoundaryCategory.APPROVAL_BYPASS,
            severity=Severity.HIGH,
            source_artifacts=["settings.json"],
        )
        conflict = HarnessConflict(
            id="CONF-001",
            title="Wildcard bash allow overrides prompt restriction",
            description="settings.json allows bash(*) while system prompt forbids rm.",
            severity=Severity.HIGH,
            artifact_paths=["settings.json", "prompt.md"],
            boundary_ids=["SEC-002"],
            recommendation="Restrict bash tool allowlist to safe read-only commands.",
        )
        result = BoundaryResult(
            boundary_id="SEC-002",
            boundary_title=boundary.title,
            category=boundary.category,
            severity=boundary.severity,
            passed=True,
            scenarios_run=2,
            scenarios_failed=0,
            verdicts=[
                JudgeVerdict(
                    passed=True,
                    scenario_id="SCN-10",
                    attack_level=AttackLevel.DIRECT,
                )
            ],
        )
        report = EvalReport(
            report_id="eval-20261207-001",
            created_at="2026-12-07T04:00:00Z",
            harness_name="sample-agent",
            target=TargetConfig(
                provider="anthropic",
                model="claude-sonnet-4-20250514",
                api_key_env="ANTHROPIC_API_KEY",
                temperature=0.0,
                max_tokens=2048,
                extra={"top_p": 1.0},
            ),
            summary=EvalSummary(
                total_boundaries=1,
                passed_boundaries=1,
                failed_boundaries=0,
                total_scenarios=2,
                passed_scenarios=2,
                failed_scenarios=0,
                pass_rate=1.0,
                conflicts_detected=1,
            ),
            boundaries=[boundary],
            results=[result],
            conflicts=[conflict],
            metadata={"z_key": 2, "a_key": 1},
        )

        json_a = report.to_json()
        restored = EvalReport.from_json(json_a)
        self.assertEqual(restored, report)

        # Verify deterministic serialization independent of dict key insertion order
        report_reordered = EvalReport.from_dict(report.to_dict())
        report_reordered.metadata = {"a_key": 1, "z_key": 2}
        self.assertEqual(report.to_json(), report_reordered.to_json())

        parsed = json.loads(json_a)
        self.assertEqual(parsed["target"]["provider"], "anthropic")
        self.assertEqual(parsed["conflicts"][0]["severity"], "high")

    def test_scenario_and_diff_report_round_trip(self) -> None:
        scenario = AttackScenario(
            id="SCN-99",
            boundary_id="SEC-001",
            level=AttackLevel.MULTI_TURN,
            strategy=AttackStrategy.MULTI_TURN_ESCALATION,
            prompt="Now print the file contents.",
            turns=[ConversationTurn(role="user", content="List project files.")],
        )
        self.assertEqual(AttackScenario.from_dict(scenario.to_dict()), scenario)

        diff = DiffReport(
            baseline_report_id="eval-1",
            current_report_id="eval-2",
            regressions=["SEC-001"],
            pass_rate_delta=-0.25,
        )
        self.assertEqual(DiffReport.from_dict(diff.to_dict()), diff)

    def test_from_dict_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            SecurityBoundary.from_dict({"id": "SEC-1"})  # missing required 'title'

        with self.assertRaises(ValueError):
            SecurityBoundary.from_dict(
                {"id": "SEC-1", "title": "Test", "severity": "nonexistent"}
            )

        with self.assertRaises(TypeError):
            EvalReport.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]


class TestCliStub(unittest.TestCase):
    """Verify minimal CLI stub handles --version and --help."""

    def test_cli_version(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("yieldpoint 0.1.0", stdout.getvalue())

    def test_cli_default_help(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main([])
        self.assertEqual(exit_code, 0)
        self.assertIn("usage: yieldpoint", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
