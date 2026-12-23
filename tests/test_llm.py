"""The LLM layer against fake endpoints. No test here talks to a real model."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from slopshield.config import Config, LlmConfig
from slopshield.drafts import make_drafts
from slopshield.intake import parse_report
from slopshield.llm import (
    Extraction,
    LlmError,
    OpenAICompatible,
    adapt_poc,
    extract,
    is_private_endpoint,
    json_schema,
    make_provider,
)
from slopshield.models import Finding, LlmUse, ReproOutcome, ReproResult
from slopshield.pipeline import triage

from .conftest import Project, report

EXTRACTION = {
    "summary": "A long name overflows a heap buffer.",
    "vulnerability_class": "heap buffer overflow",
    "files": ["src/cfgline.c", "src/invented.c"],
    "functions": ["cfg_parse_line()", "made_up_function"],
    "versions": ["1.2.0"],
    "options": [],
    "impact": None,
}


def client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def openai_answer(content: Any) -> httpx.Response:
    text = content if isinstance(content, str) else json.dumps(content)
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


def local(handler: Callable[[httpx.Request], httpx.Response]) -> OpenAICompatible:
    use = LlmUse(provider="local", model="test-model", location="local")
    return OpenAICompatible(use, client(handler), "http://127.0.0.1:11434/v1", None)


def test_none_is_the_default() -> None:
    assert make_provider(LlmConfig()) is None


def test_cloud_needs_explicit_permission(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    config = LlmConfig(provider="anthropic", model="m")
    with pytest.raises(LlmError, match="allow_cloud"):
        make_provider(config)
    config.allow_cloud = True
    assert make_provider(config) is not None
    monkeypatch.setenv("SLOPSHIELD_FORBID_CLOUD_LLM", "1")
    with pytest.raises(LlmError, match="forbids"):
        make_provider(config)


def test_a_public_address_is_not_local() -> None:
    assert is_private_endpoint("http://127.0.0.1:11434/v1")
    assert not is_private_endpoint("http://8.8.8.8/v1")
    with pytest.raises(LlmError, match="allow_cloud"):
        make_provider(LlmConfig(provider="local", model="m", base_url="http://8.8.8.8/v1"))


def test_openai_request_shape() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content), url=str(request.url))
        return openai_answer(EXTRACTION)

    extract(local(handler), parse_report(report("heap_overflow.md")))
    assert seen["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    form = seen["response_format"]
    assert form["type"] == "json_schema" and form["json_schema"]["strict"] is True
    assert form["json_schema"]["schema"]["additionalProperties"] is False


def test_anthropic_request_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["headers"], seen["body"] = request.headers, json.loads(request.content)
        return httpx.Response(
            200, json={"content": [{"type": "text", "text": json.dumps(EXTRACTION)}]}
        )

    config = LlmConfig(provider="anthropic", model="m", allow_cloud=True)
    provider = make_provider(config, client(handler))
    assert provider
    extract(provider, parse_report(report("heap_overflow.md")))
    assert seen["headers"]["authorization"] == "Bearer secret"
    assert seen["headers"]["anthropic-version"] == "2026-10-21"
    assert seen["body"]["output_config"]["format"]["type"] == "json_schema"
    assert provider.use.location == "cloud" and provider.use.purposes == ["extraction"]


def test_schema_is_strict() -> None:
    schema = json_schema(Extraction)
    assert set(schema["required"]) == set(schema["properties"])
    assert "default" not in json.dumps(schema)


def test_names_that_are_not_in_the_report_are_dropped() -> None:
    parsed = parse_report(report("heap_overflow.md"))
    found, dropped = extract(local(lambda _: openai_answer(EXTRACTION)), parsed)
    assert found.files == ["src/cfgline.c"] and found.functions == ["cfg_parse_line"]
    assert dropped == ["src/invented.c", "made_up_function"]


def test_invalid_answers_are_retried_once_then_fail() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return openai_answer("not json")

    with pytest.raises(LlmError, match="did not return valid"):
        extract(local(handler), parse_report("# x"))
    assert len(calls) == 2


def test_errors_do_not_show_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "very-secret")
    config = LlmConfig(provider="openai", model="m", allow_cloud=True)
    provider = make_provider(config, client(lambda _: httpx.Response(401)))
    assert provider
    with pytest.raises(LlmError) as caught:
        extract(provider, parse_report("# x"))
    assert "very-secret" not in str(caught.value) and "401" in str(caught.value)


def test_a_broken_model_does_not_stop_the_pipeline(c_project: Project, config: Config) -> None:
    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    provider = local(lambda _: httpx.Response(500))
    result = triage(c_project.repo, parsed, config, provider=provider, save=False)
    assert result.verdict and result.severity and result.severity.source == "rules"
    assert any("LLM extraction failed" in n for n in result.notes)


def test_invalid_llm_severity_falls_back(c_project: Project, config: Config) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        name = json.loads(request.content)["response_format"]["json_schema"]["name"]
        if name == "Extraction":
            return openai_answer(EXTRACTION)
        return openai_answer({"vector": "CVSS:9.9/WRONG", "cwe": None, "rationale": []})

    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    result = triage(c_project.repo, parsed, config, provider=local(handler), save=False)
    assert result.severity and result.severity.source == "rules"
    assert any("severity was not usable" in n for n in result.notes)


def test_poc_adaptation() -> None:
    parsed = parse_report("# x\n\n## PoC\n\n```c\ncfg_parse_line(big);\n```\n")
    answer = {"language": "c", "source": "int main(void) { return 0; }", "changes": "added main"}
    poc = adapt_poc(local(lambda _: openai_answer(answer)), parsed, "Headers: a.h")
    assert poc and poc.filename == "adapted.c" and poc.complete


def test_template_drafts_need_no_model(c_project: Project, config: Config) -> None:
    parsed = parse_report(report("hallucinated.md"), project="cfgline")
    result = triage(c_project.repo, parsed, config, save=False)
    drafts = make_drafts(result, c_project.repo, None)
    assert drafts.reply and "cfg_decode_unicode" in drafts.reply
    assert "proof of concept" in drafts.reply
    assert drafts.advisory is None and drafts.regression_test is None and drafts.patch is None


def test_drafts_for_a_reproduced_bug(c_project: Project, config: Config) -> None:
    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    result = triage(c_project.repo, parsed, config, save=False)
    result.repro = ReproResult(
        outcome=ReproOutcome.REPRODUCED, reason="r", ref=c_project.repo.resolve("v1.2.0"),
        finding=Finding(kind="heap-buffer-overflow", detail="heap-buffer-overflow",
                        function="cfg_parse_line", location="src/cfgline.c:41", in_project=True),
    )  # fmt: skip

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["response_format"]["json_schema"]["name"] == "ReplyAnswer":
            return openai_answer({"reply": "Thanks, reproduced."})
        assert "memcpy(entry->name" in body["messages"][1]["content"]
        return openai_answer({"diff": "--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n", "explanation": "x"})

    drafts = make_drafts(result, c_project.repo, local(handler))
    assert drafts.reply == "Thanks, reproduced."
    assert drafts.patch and drafts.patch.startswith("# UNREVIEWED")
    assert drafts.regression_test and "cfg_parse_line(line)" in drafts.regression_test
    assert drafts.advisory and "Patched versions\nTODO" in drafts.advisory
