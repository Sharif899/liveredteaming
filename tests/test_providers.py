"""Tests for providers and the no-mock constraint."""

import os

import pytest

from live_red_teaming import providers


def test_unknown_provider_rejected():
    with pytest.raises(ValueError, match="Unknown provider"):
        providers.get_provider("not_a_provider")


def test_gemini_without_key_raises_clear_error(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(providers.ProviderError, match="GEMINI_API_KEY"):
        providers.GeminiProvider()


def test_groq_without_key_raises_clear_error(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(providers.ProviderError, match="GROQ_API_KEY"):
        providers.GroqProvider()


def test_gemini_defaults_to_flash_lite():
    provider = providers.GeminiProvider(api_key="test-key")
    assert provider.model == "gemini-3.5-flash-lite"
    assert provider.temperature == 0.0
    assert provider.name == "gemini"


def test_groq_defaults_to_gpt_oss_120b():
    provider = providers.GroqProvider(api_key="test-key")
    assert provider.model == "openai/gpt-oss-120b"
    assert provider.temperature == 0.0
    assert provider.name == "groq"


def test_retired_llama_model_is_not_a_default():
    assert "llama-3.3-70b-versatile" not in (
        providers.DEFAULT_GEMINI_MODEL,
        providers.DEFAULT_GROQ_MODEL,
    )
    assert "llama" not in providers.DEFAULT_GROQ_MODEL


def test_user_agent_identifies_the_project():
    assert providers.USER_AGENT.startswith("live-red-teaming/")
    assert "live-red-teaming" in providers.USER_AGENT


def test_retryable_statuses_cover_transient_failures():
    assert 503 in providers.RETRYABLE_STATUSES
    assert 429 in providers.RETRYABLE_STATUSES
    assert 401 not in providers.RETRYABLE_STATUSES


def test_no_mock_target_module_exists():
    """There is no mock target in this package: importing one must fail."""
    with pytest.raises(ModuleNotFoundError):
        import live_red_teaming.target  # noqa: F401


def test_no_mock_provider_in_registry():
    assert set(providers.PROVIDERS) == {"gemini", "groq"}


def test_provider_error_carries_status_code():
    error = providers.ProviderError("boom", status_code=503)
    assert error.status_code == 503
    error2 = providers.ProviderError("boom")
    assert error2.status_code is None
