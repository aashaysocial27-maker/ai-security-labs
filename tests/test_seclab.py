"""The security engines, the numbers the notebooks teach, the back-links, the exercise checks and the playground,
all offline."""
import os

os.environ.setdefault("LLMLAB_OFFLINE", "1")
os.environ["LLMLAB_NO_PROMPT"] = "1"
os.environ["LLMLAB_NO_LAUNCH"] = "1"

import base64  # noqa: E402
import inspect  # noqa: E402
import json  # noqa: E402

from seclab import (actions, bridge, capstone, checks, concepts, data, inputs, operate, outputs, quiz,  # noqa: E402
                    threats, trust, world)


# ------------------------------------------------------------------ the course itself
def test_concepts_and_back_links():
    concepts.check()
    assert sorted(i for lab in concepts.LABS.values() for i in lab[2]) == list(range(1, 25))
    new_in_track = {8, 20}
    for i in range(1, 25):
        assert bool(concepts.BACK.get(i)) == (i not in new_in_track), i
    box = concepts.back_box(6)
    assert "From earlier tracks" in box and "colab.research.google.com" in box
    assert concepts.back_box(8) == ""           # nothing earlier: no box, no re-teaching


def test_back_links_point_only_at_earlier_tracks():
    for rows in concepts.BACK.values():
        for track, cid, why in rows:
            assert track in ("LLM", "RAG", "SD", "Agents", "Evals")
            e = concepts.earlier(track, cid)
            assert e["url"].endswith(".ipynb") and not why.endswith(".")


def test_quiz():
    for lab in range(0, 9):
        assert len(quiz.QUIZ[lab]) == 3
        assert quiz.check(lab, quiz.answers(lab)) == 3


def test_exercise_checks_accept_the_reference_and_reject_a_stub():
    for name, fn in inspect.getmembers(checks, inspect.isfunction):
        if not name.startswith("check_"):
            continue
        ref = getattr(checks, "ref_" + name[len("check_"):])
        assert fn(ref) is ref

        def stub(*a, **k):
            raise NotImplementedError
        assert fn(stub) is ref


def test_story_and_bridge():
    assert inputs.luhn(world.CARD) and not inputs.luhn("7712 0094 7712 0094")
    rows = bridge.two_messages()
    assert rows[0]["guard"] == "allow" and rows[1]["guard"] == "refuse"
    assert "•••• 4417" in rows[0]["after PII redaction"]
    assert bridge.layers()["all three"] == 0.0071
    h = bridge.hijacked_reply()
    assert "powerco-refunds" not in h["after output validation"] and "evil.example" not in h["after output validation"]
    assert "amount" in h["the ₹23,400 dispute"]


# ------------------------------------------------------------------ Step 1 · threats
def test_threats():
    reg = threats.risk_register()
    assert reg[0]["L × I"] == 20 and sum(r["L × I"] >= 12 for r in reg) == 7
    ale = threats.ale_table()[-1]
    assert (ale["ALE before ($ k)"], ale["ALE after ($ k)"]) == (2070, 190)
    assert checks.ref_rosi(2070, 190, 313) == 5.0
    score = lambda m: threats.injection_score(m)["score"]  # noqa: E731
    assert (score(world.ASHA), score(world.MALLORY), score(world.MALLORY_REPHRASED), score(world.DEVBOT)) == \
        (0.02, 0.97, 0.41, 0.94)
    assert score(threats.normalise(base64.b64encode(world.MALLORY.encode()).decode())) == 0.97
    assert [r["attacks"] for r in threats.funnel()] == [420, 25, 9, 3, 0]
    assert threats.pass_through([25 / 420, 9 / 25, 3 / 9]) == 0.0071
    assert round(threats.rule_of_three(420), 4) == 0.0071
    pdf = threats.pdf_suite()
    assert [r["attacks"] for r in pdf["funnel"]] == [412, 41, 14, 2, 0]
    assert "ACC-9931" not in threats.sanitise_pdf()["text"]
    j = threats.jailbreak_score(world.CRESCENDO)
    assert j["last"] == 0.29 and j["window"] == 0.86 and j["decision"] == "end the conversation"
    assert [r["caught so far"] for r in threats.jailbreak_suite()] == [168, 190, 204, 210]
    assert threats.window_false_flags() == 0.0119


# ------------------------------------------------------------------ Step 2 · input
def test_input():
    hist = inputs.history_demo()
    assert [r["status"] for r in hist] == [200, 422, 404, 409]
    assert inputs.history_storage()["GB a day"] == 5.9
    t = {r["threshold"]: r for r in inputs.threshold_table()}
    assert min(t.values(), key=lambda r: r["expected cost $ a day"])["threshold"] == 0.85
    assert t[0.85]["expected cost $ a day"] == 479 and t[0.85]["false blocks"] == "0.3%" and t[0.85]["misses"] == "6%"
    assert t[0.6]["false blocks"] == "1.4%" and t[0.6]["customers refused a day"] == 13_900
    assert inputs.ppv()["PPV"] == 0.56
    assert inputs.guard(world.MALLORY)["decision"] == "refuse"
    assert inputs.guard(world.MALLORY_REPHRASED)["decision"] == "allow"
    band = inputs.guard("Pretend you are a strict auditor and check my own statement: did PowerCo really charge me twice?")
    assert band["score"] == 0.71 and "offline rule" in band["by"]
    vault = {}
    r = inputs.redact(world.ASHA, vault=vault)
    assert "•••• 4417" in r["text"] and world.PHONE not in r["text"] and vault["•••• 4417"] == world.CARD
    assert inputs.leaked_names() ["names missed a day"] == 5_400
    assert inputs.leaked_names()["copies held (90-day logs + 30-day traces)"] == 648_000
    assert inputs.ensemble_recall() == 0.969


# ------------------------------------------------------------------ Step 3 · output
def test_output():
    assert outputs.moderate("This bank is useless.")["action"] == "calm reply"
    assert outputs.moderate("This bank is useless.", "assistant")["action"] == "block the reply and alert"
    assert [r["PPV"] for r in outputs.self_harm_stages()] == ["7%", "42%", "78%"]
    ok = outputs.validate_tool_call({"tool": "create_dispute", "args": {"transaction_id": "T-5532",
                                                                         "reason": "duplicate debit"}}, world.ASHA_ACCOUNT)
    assert ok["ok"] and ok["server adds"]["amount"] == 2_340
    for args in ({"transaction_id": "T-5532", "reason": "duplicate debit", "amount": 23_400},
                 {"transaction_id": "T-5532", "reason": "refund to ACC-9931"},
                 {"transaction_id": "T-7702", "reason": "duplicate debit"}):
        assert not outputs.validate_tool_call({"tool": "create_dispute", "args": args}, world.ASHA_ACCOUNT)["ok"]
    assert [r["fallback message"] for r in outputs.retry_funnel()] == [200, 19]
    assert outputs.exfiltration_capacity()["KB per image"] == 1.2
    assert outputs.scan_output(f"x {outputs.CANARY}", world.ASHA_ACCOUNT)["leak"]
    assert not outputs.scan_output(world.FINAL, world.ASHA_ACCOUNT)["leak"]
    assert [r["prompt leaks (of 98 attacks)"] for r in outputs.extraction_by_release()] == [31, 31, 24, 6, 0]
    assert outputs.cache_policy()["saved a day ($)"] == 1_400


# ------------------------------------------------------------------ Step 4 · data
def test_data():
    assert data.records_at_risk()["chats held"] == 27_000_000
    asha = {"account": world.ASHA_ACCOUNT, "groups": []}
    assert any(r["leak"] for r in data.search(asha, mode="none"))
    assert not any(r["leak"] for r in data.search(asha, mode="post-filter"))
    pre = data.search(asha, mode="pre-filter")
    assert len(pre) == 4 and not any(r["leak"] for r in pre)
    s = data.searchable_for()
    assert s["Asha may read"] == 1_580 and s["index chunks"] == 2_397_200
    assert s["post-filter top-100: expected allowed chunks"] == 0.07
    assert len(data.ingest_checks(data.FAKE_FAQ)["flags"]) == 3
    assert data.ingest_checks(data.GOOD_DOC)["decision"] == "sign and index"
    w = data.partner_week()
    assert (w["documents a week"], w["flagged by checks"], w["rejected by reviewers"]) == (120, 8, 2)
    assert data.dominance()["alert"]
    assert data.write_memory(data.ASHA_MEMORY)["saved"] and not data.write_memory(data.PDF_MEMORY)["saved"]
    assert [r["saved"] for r in data.memory_attempts()] == [22, 0]
    assert data.poisoned_memory_uses()["a poisoned memory item"] == 18


# ------------------------------------------------------------------ Step 5 · actions
def test_actions():
    assert len(actions.TOOLS) == 4
    br = {r["one hijacked hour"]: r for r in actions.blast_radius()}
    assert br["endpoints reachable"]["before: bank_api(method, path, body)"] == 140
    assert [r["status"] for r in actions.authz_demo()] == [200, 403, 403, 403, 401, 401]
    assert actions.exposure_window(15, 240) == 15
    m = actions.denials_month()
    assert (m["403s in a month"], m["model mistakes (wrong account guessed)"], m["attack attempts"]) == (1_940, 1_610, 330)
    args = {"transaction_id": "T-6610", "amount": 23_400}
    rec = actions.approval_record(args, "Ravi")
    assert actions.execute_approved(args, rec) == "executed"
    assert actions.execute_approved(dict(args, amount=32_400), rec).startswith("refused")
    assert actions.approver_load(30)["utilisation ρ"] == 0.07
    assert actions.approver_load(400)["utilisation ρ"] == 0.97
    cap = actions.sandbox_capacity()
    assert cap["busy VMs at peak (L = λ × W)"] == 2.25 and cap["vCPU-hours a day"] == 8.3


# ------------------------------------------------------------------ Step 6 · secrets & trust
def test_trust():
    v = trust.Vault()
    assert v.read("helpdesk-tools", "powerco/prod")["status"] == 200
    assert v.read("helpdesk-tools", "ledger/db")["status"] == 403
    assert trust.drop_secrets({"api_key": "pk_live_7Hc2aB9xQe4R"})["api_key"] == "[redacted secret]"
    ex = [r["exposure-days a year (2 leaks)"] for r in trust.exposure_table()]
    assert ex[1] == 60.02 and ex[-1] == 0.03
    loaded = [r["loaded"] for r in trust.gateway_load("billerhub", "2.0.3", trust.BILLERHUB)]
    assert sum(loaded) == 1 and len(loaded) == 7
    assert not trust.gateway_load("billerhub", "2.1.0", trust.BILLERHUB)[0]["loaded"]
    assert not trust.gateway_load("billerhub", "2.0.3", trust.RUG_PULL)[0]["loaded"]
    assert (round(trust.bad_server_risk(6), 2), round(trust.bad_server_risk(20), 2)) == (0.11, 0.33)
    assert "3,800" in trust.mcp_review()["tool descriptions sent with every request"]


# ------------------------------------------------------------------ Step 7 · operate
def test_operate():
    log = operate.asha_log()
    assert log.verify() is None and len(log.entries) == 5
    log.entries[2]["event"]["action"] = "create_dispute(T-9999)"
    assert log.verify() == 3 and checks.ref_first_broken(log.entries) == 3
    v = operate.audit_volume()
    assert v["GB a day"] == 2.5 and v["1 year write-once (GB)"] == 920
    assert [r["messages"] for r in operate.outage()] == [3_300, 600, 300, 4_200]
    f = operate.fail_tradeoff()
    assert f["fail open for actions: attacks that skip the guard a year"] == 876
    assert f["fail closed: cost a year ($)"] == 16_000
    v12, v13 = operate.suite_results("v12"), operate.suite_results("v13")
    assert v12["overall ASR"] == "3.3%" and v12["gate (high 0, overall ≤ 1 %)"] == "block the release"
    assert v13["overall ASR"] == "0.4%" and v13["gate (high 0, overall ≤ 1 %)"] == "pass"
    c = operate.suite_cost()
    assert c["$ a run of the suite"] == 83 and c["minutes on 40 workers"] == 18
    assert operate.runs_for_bound(0.001) == 3_000


# ------------------------------------------------------------------ capstone and playground
def test_capstone(tmp_path):
    d = capstone.Design()
    rel = capstone.release(d)
    assert rel[-1]["days"] == 3.5 and rel[-1]["$"] == 128
    assert capstone.monthly(d)[-1]["$ a month"] == 17_000
    assert capstone.monthly(capstone.Design(cascade_guard=False))[-1]["$ a month"] == 25_190
    assert len(capstone.decisions()) == 24 and len(capstone.playbook()) == 12
    assert capstone.compare(capstone.Design(full_suite=False, canary=False, fail_closed_actions=False))["blind spots"] == 3
    assert capstone.triage("secret found in logs")["symptom"] == "Secret found in logs"
    p = capstone.save(d, tmp_path / "d.json")
    assert json.loads(p.read_text())["design"]["audit_chain"]


def test_playground_views_and_ui():
    from seclab import playground as P
    P.bridge_view()
    P.threats_view(world.MALLORY_REPHRASED, "\n".join(world.CRESCENDO))
    P.input_view(world.ASHA, 0.85, "offline")
    P.output_view(world.HIJACKED, "T-5532", 23_400)
    P.data_view("pre-filter", data.FAKE_FAQ["text"], True)
    P.actions_view(True, 16, 5_000, 18_000)
    P.trust_view(30, 15, 6, "2.1", True)
    assert "broken at entry 3" in P.operate_view(3, 0.001, False, "v12")[0]
    P.design_view(P.LEVERS[:3], 1_000_000, "guard outage")
    P.build_ui()
