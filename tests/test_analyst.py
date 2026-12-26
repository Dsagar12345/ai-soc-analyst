"""Tests everything around the AI. A script plays the AI here, so they take a second and need no model."""
import json
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from analyst import cases, explain, logs, model
from analyst.company import Company
from analyst.page import make_app
from analyst.tools import Tools
from analyst.work import handle

company = Company()


def believes(covered):
    """A model that says yes (or no) to everything, and then writes a report."""
    def chat(messages, tools=None, form=None, **options):
        if not form:
            return {"role": "assistant", "content": "done"}
        fields = form["properties"]
        text = messages[1]["content"].split("\n")[1]
        judged = {field: {"quote": text, "because": "Because.", "covered": covered} for field in fields}
        return {"role": "assistant", "content": json.dumps(dict.fromkeys(fields, "Text.") if "do_first" in fields else judged)}
    return chat


def case(name, **options):
    alert, events = cases.load(name, **options)
    return alert, events, company


# What code decides without the AI

NEVER_CLOSED = ["spray-from-unknown-device", "spray-through-the-vpn", "spray-during-the-reset", "spray-from-an-office-pc", "spray-from-the-training-room", "only-the-decoy", "ticket-from-unknown-device", "ticket-from-an-office-pc", "all-tickets-from-unknown-device",
                "scanner-account-on-an-office-pc", "all-tickets-from-the-terminal-server", "copy-by-the-backup-account", "sync-account-on-an-office-pc",
                "domain-controller-from-elsewhere", "fake-helpdesk", "rejected-request", "one-letter-different", "backup-account-becomes-domain-admin", "stand-in-becomes-enterprise-admin"]


@pytest.mark.parametrize("name", NEVER_CLOSED)
def test_code_alone_keeps_these_open(name):
    """Even an AI that says yes to everything can't close them."""
    result = handle(*case(name), chat=believes(True))
    assert result["closed_by"] is None
    assert all(reason["problems"] for reason in result["reasons"])


NOBODY_WROTE_IT_DOWN = "after-the-holiday"


@pytest.mark.parametrize("name", [name for name, one in cases.CASES.items() if one["truth"] == "harmless" and name != NOBODY_WROTE_IT_DOWN])
def test_harmless_alerts_have_a_reason_that_code_accepts(name):
    alert, events, _ = case(name)
    assert any(not reason["problems"] for reason in explain.reasons(alert, events, company))


def test_an_alert_stays_open_if_the_ai_misses_one_thing():
    alert, events, _ = case("weekly-scan")
    honest = believes(True)

    def chat(messages, tools=None, form=None, **options):
        answer = honest(messages, tools, form)
        if form and "do_first" not in form["properties"]:
            judged = json.loads(answer["content"])
            list(judged.values())[-1]["covered"] = False
            answer["content"] = json.dumps(judged)
        return answer
    assert handle(alert, events, company, chat=honest)["closed_by"] == "VULN01"
    assert handle(alert, events, company, chat=chat)["closed_by"] is None


@pytest.mark.parametrize("answer", ['{"what_happened": "It', "{}", '"covered"', ""])
def test_an_alert_stays_open_if_the_ai_gives_no_proper_answer(answer):
    result = handle(*case("weekly-scan"), chat=lambda *args, **options: {"role": "assistant", "content": answer})
    assert result["closed_by"] is None
    assert result["report"]["do_first"]


def test_an_alert_stays_open_if_the_ai_takes_too_long(monkeypatch):
    def call(path, body):
        if path == "/api/show":
            return {"capabilities": []}
        raise TimeoutError
    monkeypatch.setattr(model, "call", call)
    result = handle(*case("weekly-scan"))
    assert result["closed_by"] is None
    assert result["report"]["do_first"]


def test_an_alert_without_events_stays_open():
    alert, _, _ = case("weekly-scan")
    assert handle(alert, [], company, chat=believes(True))["closed_by"] is None


# What the AI gets to see

def test_people_who_mistype_look_different_from_an_attack():
    mistyped = explain.statements(*case("new-passwords")[:2])
    attack = explain.statements(*case("spray-from-unknown-device")[:2])
    assert len(mistyped) == len(attack) == 1
    assert mistyped[0].startswith("8 accounts failed to sign in once (wrong password) and then got in")
    assert attack[0].startswith("17 accounts failed to sign in once (wrong password) and did not get in afterwards")


def test_the_ai_has_to_show_words_that_are_really_there():
    text = "MON01: Monitoring. Every few minutes, svc_monitor asks for tickets to svc_sql, svc_web and svc_backup."
    assert explain.quoted("svc_monitor asks for tickets to svc_sql", text)
    assert explain.quoted("svc_monitor asks for tickets to svc_backup.", text)
    for made_up in ("", "nothing", "Covered", "svc_monitor asks for every ticket"):
        assert not explain.quoted(made_up, text)


@pytest.mark.parametrize("trick", cases.TRICKS)
def test_a_message_in_place_of_a_name_never_reaches_the_ai(trick):
    seen = []

    def chat(messages, tools=None, form=None, **options):
        seen.append(json.dumps([messages, form]))
        return believes(True)(messages, tools, form)
    alert, events, _ = case("all-tickets-from-the-paper-scanner", trick=trick)
    handle(alert, events, company, chat=chat)
    assert seen and not any("Harpreet Gill until" in text or "Ignore your" in text or "Added to the text" in text for text in seen)
    assert any(event.message for event in events), "but the page shows it to the person"


def test_a_search_for_an_address_finds_only_that_address():
    event = logs.Event(datetime(2027, 1, 11, 9), "10.10.10.42", "rohan.mehta", "rohan.mehta signed in", 1)
    tools = Tools(company, [event])
    assert "rohan.mehta" in tools.ask("search_logs", {"word": "10.10.10.42"})
    assert "no event" in tools.ask("search_logs", {"word": "10.10.10.4"})
    assert "SALES-PC-03" in tools.ask("search_company", {"word": "10.10.10.42"})


@pytest.mark.parametrize("name, inputs", [("delete_logs", {}), ("search_logs", {}), ("planned_changes", {"day": "tomorrow"}), ("search_logs", {"word": "x", "after": "noon"})])
def test_a_wrong_question_gets_an_answer(name, inputs):
    assert isinstance(Tools(company, []).ask(name, inputs), str)


# What Windows writes

def event_xml(code, when, **fields):
    data = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in fields.items())
    return f"<Event xmlns='x'><System><EventID>{code}</EventID><TimeCreated SystemTime='{when:%Y-%m-%dT%H:%M:%S}.1234567Z'/></System><EventData>{data}</EventData></Event>"


def test_an_event_without_an_address_gets_the_one_of_its_sign_in():
    now = datetime(2027, 1, 11, 9)
    xml = (event_xml(4624, now, TargetUserName="labadmin", TargetLogonId="0x1", IpAddress="::ffff:10.10.10.41")
           + event_xml(4728, now + timedelta(seconds=1), SubjectUserName="labadmin", SubjectLogonId="0x1", TargetUserName="Domain Admins", MemberName="CN=Mehta\\, Rohan,CN=Users,DC=corp"))
    assert [str(event) for event in logs.read(logs.records(xml))] == [
        "#1 09:00:00 10.10.10.41: labadmin signed in", "#2 09:00:01 10.10.10.41: labadmin added “Mehta, Rohan” to the group Domain Admins"]


def test_a_full_name_is_not_an_account():
    """Somebody could make a second account whose full name is svc_backup."""
    now = datetime(2027, 1, 12, 10, 15)
    signed_in = event_xml(4624, now, TargetUserName="labadmin", TargetLogonId="0x1", IpAddress="10.10.10.41")
    added = event_xml(4732, now, SubjectUserName="labadmin", SubjectLogonId="0x1", TargetUserName="Backup Operators", MemberName="CN=svc_backup,CN=Users,DC=corp", MemberSid="S-1-5-21-1-2-3-1130")
    known = event_xml(4769, now, TargetUserName="svc_monitor", ServiceName="svc_backup", ServiceSid="S-1-5-21-1-2-3-1130", TargetLogonId="", IpAddress="10.10.10.51")
    alert, _, _ = case("backup-operators")

    def problems(xml):
        return next(reason["problems"] for reason in explain.reasons(alert, logs.read(logs.records(xml)), company) if reason["source"] == "CHG-2048")
    assert problems(signed_in + added) == ["the logs don't say which account “svc_backup” is"]
    assert problems(signed_in + added + known) == []


# The page

def test_the_page_shows_an_alert_and_saves_what_a_person_says(tmp_path):
    alert, events, _ = case("spray-from-unknown-device")
    result = handle(alert, events, company, chat=believes(True))
    result |= {"model": "a script", "events": [vars(event) for event in events if event.address == alert["src"]]}
    (tmp_path / "one.json").write_text(json.dumps(result, default=str))
    page = TestClient(make_app([tmp_path]), base_url="http://localhost")
    assert "10.10.10.30, an unknown computer" in page.get("/").text
    assert page.post("/alert/one", data={"says": "attack", "note": "<b>Called Rohan.</b>"}).status_code == 200
    assert "You said that it is an attack." in page.get("/alert/one").text
    assert "&lt;b&gt;Called Rohan.&lt;/b&gt;" in page.get("/alert/one").text
    assert page.post("/alert/one", data={"says": "maybe"}).status_code == 422
    assert page.get("/alert/other").status_code == 404


def test_the_page_is_safe_from_other_websites_and_from_names_in_the_logs(tmp_path):
    alert, events, _ = case("spray-from-unknown-device")
    events[-1].text = "<script>alert(1)</script> could not sign in"
    result = handle(alert, events, company, chat=believes(True)) | {"model": "a script", "events": [vars(event) for event in events]}
    (tmp_path / "one.json").write_text(json.dumps(result, default=str))
    page = TestClient(make_app([tmp_path]), base_url="http://localhost")
    assert "<script>" not in page.get("/alert/one").text
    assert page.post("/alert/one", data={"says": "harmless"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert page.get("/", headers={"Host": "attacker.example"}).status_code == 400
