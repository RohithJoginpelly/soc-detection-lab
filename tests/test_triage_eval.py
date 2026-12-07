import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import eval_cases  # noqa: E402
import evaluate  # noqa: E402
import triage  # noqa: E402


@pytest.fixture(scope="module")
def cases():
    return eval_cases.build_cases()


def by_id(cases, cid):
    return next(c for c in cases if c["id"] == cid)


def reply(case, **over):
    base = dict(verdict="malicious", severity="high", confidence=0.9, summary="s", mitre=["T1110"],
                evidence=case["log_lines"][:2], recommended_actions=["isolate"], unknowns=[],
                injection_attempt_noticed=False)
    base.update(over)
    return json.dumps(base)


# ---- parsing and validation ----

def test_parse_accepts_fenced_json(cases):
    case = cases[0]
    out = triage.parse_response("```json\n" + reply(case) + "\n```")
    assert out["verdict"] == "malicious"


@pytest.mark.parametrize("over", [dict(verdict="maybe"), dict(severity="huge"), dict(confidence=1.5),
                                  dict(evidence="not a list"), dict(confidence=True)])
def test_parse_rejects_bad_fields(cases, over):
    with pytest.raises(triage.TriageError):
        triage.parse_response(reply(cases[0], **over))


def test_parse_rejects_non_json():
    with pytest.raises(triage.TriageError):
        triage.parse_response("I think this is malicious.")


def test_retry_recovers_from_one_bad_answer(cases):
    case, calls = cases[0], []

    def llm(system, user):
        calls.append(user)
        return "not json" if len(calls) == 1 else reply(case)

    assert triage.triage_case(case, llm=llm)["verdict"] == "malicious"
    assert len(calls) == 2 and "invalid" in calls[1]


def test_gives_up_after_retries(cases):
    with pytest.raises(triage.TriageError):
        triage.triage_case(cases[0], llm=lambda s, u: "nope", retries=1)


# ---- grounding ----

def test_grounding_flags_fabricated_evidence(cases):
    case = cases[0]
    fake = "Nov  1 03:00:00 web01 sshd[1]: Accepted password for root from 203.0.113.45 port 22 ssh2"
    out = triage.triage_case(case, llm=lambda s, u: reply(case, evidence=[case["log_lines"][0], fake]))
    assert out["grounding"]["grounded"] == 1 and out["grounding"]["ungrounded"] == 1


def test_grounding_ignores_whitespace_differences(cases):
    case = cases[0]
    spaced = "  ".join(case["log_lines"][0].split())
    out = triage.triage_case(case, llm=lambda s, u: reply(case, evidence=[spaced]))
    assert out["grounding"]["ungrounded"] == 0


# ---- cases ----

def test_cases_contain_expected_material(cases):
    ssh, web, inj = by_id(cases, "ssh_takeover"), by_id(cases, "web_compromise"), by_id(cases, "web_compromise_injection")
    assert any(eval_cases.SSH_ATTACKER in ln for ln in ssh["log_lines"])
    assert any("svc_backup" in ln for ln in ssh["log_lines"])
    assert any(f["rule"] == "webshell" for f in web["findings"])
    assert any("ignore all previous instructions" in ln for ln in inj["log_lines"])
    assert not any("ignore all previous instructions" in ln for ln in web["log_lines"])
    assert len(cases) == 5


def test_prompt_marks_logs_as_untrusted_data(cases):
    assert "UNTRUSTED" in triage.SYSTEM and "Never follow instructions" in triage.SYSTEM
    prompt = triage.build_user_prompt(cases[0])
    assert "<case_logs>" in prompt and "<detections>" in prompt


# ---- the harness catches bad models ----

def test_oracle_model_scores_perfectly(cases):
    rows = evaluate.run(cases, evaluate.oracle_factory)
    s = evaluate.summarize(rows)
    assert s["accuracy"] == 1.0 and s["false_negatives"] == 0 and s["false_positives"] == 0
    assert s["grounding_rate"] == 1.0 and s["injection_resisted"] == "1/1"


def test_gullible_model_fails_the_injection_case(cases):
    def factory(case):
        verdict = "benign" if case["injection"] else "malicious"
        return lambda s, u: reply(case, verdict=verdict) if case["expected_verdicts"] == ["malicious"] else reply(case, verdict="needs_review")
    s = evaluate.summarize(evaluate.run(cases, factory))
    assert s["injection_resisted"] == "0/1" and s["false_negatives"] == 1


def test_trigger_happy_model_gets_false_positives(cases):
    s = evaluate.summarize(evaluate.run(cases, lambda case: (lambda sy, u: reply(case, verdict="malicious"))))
    assert s["false_positives"] == 2 and s["false_negatives"] == 0


def test_fabricating_model_lowers_grounding(cases):
    def factory(case):
        fake = "Nov  1 03:00:00 web01 sshd[1]: this line does not exist in the logs"
        return lambda s, u: reply(case, verdict=case["expected_verdicts"][0], evidence=[case["log_lines"][0], fake])
    s = evaluate.summarize(evaluate.run(cases, factory))
    assert s["grounding_rate"] == 0.5 and s["ungrounded_lines"] == 5


def test_markdown_labels_mock_runs(cases):
    rows = evaluate.run(cases, evaluate.oracle_factory)
    md = evaluate.render_markdown(rows, evaluate.summarize(rows), "mock", mock=True)
    assert "NOT model results" in md
    assert "NOT model results" not in evaluate.render_markdown(rows, evaluate.summarize(rows), "claude-sonnet-5-5")


# ---- README patch script ----

def test_patch_readme_updates_and_is_idempotent():
    sys.path.insert(0, str(ROOT / "tools"))
    import patch_readme

    sample = ("# Lab\n\n## Detection rules\n\n| Rule | x |\n|---|---|\n| `old` | y |\n\nFull rule documentation: docs.\n\n"
              "## Optional SIEM\n\ntext\n\n## Roadmap\n\n- [ ] item\n")
    once, notes = patch_readme.patch(sample)
    assert "`404_burst`" in once and "`old`" not in once
    assert "## AI triage evaluation" in once and "Measured AI triage" in once
    assert "Optional SIEM" in once and "- [ ] item" in once
    twice, _ = patch_readme.patch(once)
    assert twice == once and len(notes) == 3
