import io
import json
import urllib.error

import pytest

import evaluate
import llm_providers


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def reply(text):
    return FakeResp(json.dumps({"choices": [{"message": {"content": text}}]}).encode())


def test_make_llm_sends_openai_style_request(monkeypatch):
    seen = {}

    def fake_urlopen(req, timeout=0):
        seen["url"] = req.full_url
        seen["auth"] = req.get_header("Authorization")
        seen["body"] = json.loads(req.data)
        return reply('{"ok": true}')

    monkeypatch.setenv("GROQ_API_KEY", "k-test")
    monkeypatch.setattr(llm_providers.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(llm_providers.time, "sleep", lambda s: None)
    out = llm_providers.make_llm("groq", "some-model")("SYS", "USER")
    assert out == '{"ok": true}'
    assert seen["url"].endswith("/chat/completions")
    assert seen["auth"] == "Bearer k-test"
    assert seen["body"]["model"] == "some-model"
    assert [m["role"] for m in seen["body"]["messages"]] == ["system", "user"]


def test_rate_limit_is_retried(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout=0):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(req.full_url, 429, "slow down", {}, io.BytesIO(b"rate"))
        return reply("done")

    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(llm_providers.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(llm_providers.time, "sleep", lambda s: None)
    assert llm_providers.make_llm("gemini", "m")("s", "u") == "done"
    assert len(calls) == 2


def test_missing_key_exits_without_leaking(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit) as e:
        llm_providers.make_llm("openrouter", "m")
    assert "OPENROUTER_API_KEY" in str(e.value)


def test_free_provider_needs_a_model(monkeypatch):
    monkeypatch.setattr("sys.argv", ["evaluate.py", "--provider", "groq"])
    with pytest.raises(SystemExit) as e:
        evaluate.main()
    assert "--model" in str(e.value)


def test_free_provider_run_is_labelled_with_its_model(monkeypatch, capsys):
    def fake_make_llm(provider, model):
        import eval_cases

        def llm(system, user):
            for c in eval_cases.build_cases():
                if c["log_lines"][0] in user:
                    return evaluate.oracle_factory(c)(system, user)
            raise AssertionError("unknown case")
        return llm

    monkeypatch.setattr(evaluate.llm_providers, "make_llm", fake_make_llm)
    monkeypatch.setattr("sys.argv", ["evaluate.py", "--provider", "groq", "--model", "x-model"])
    evaluate.main()
    out = capsys.readouterr().out
    assert "groq/x-model" in out
    assert "MOCK RUN" not in out
