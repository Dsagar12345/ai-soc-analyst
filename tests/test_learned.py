"""Tests what the program learns from the decisions of people, and what an attacker can't teach it. A script plays the AI."""
import html
import json
import re
import shutil
import time
from datetime import date, datetime

import pytest
from fastapi.testclient import TestClient

from analyst import cases, files, network, notes, stories, watch
from analyst.company import FOLDER, Company
from analyst.knowledge import Knowledge
from analyst.learned import AGAIN, Learned, not_then
from analyst.page import export, make_app
from analyst.stories import load
from analyst.work import decide, look_again
from test_network import Detector, detector, now, says  # noqa: F401  "detector" is a fixture

company, knowledge = Company(), Knowledge(ask=None)
STORIES = stories.STORIES
NOTES = json.loads((cases.FOLDER / "notes.json").read_text(encoding="utf-8"))
WIDGET = STORIES["weather-widget"]


def taught(one, name="first", sample=False, **limits):
    """A program that has seen this alert, and a person has said that the same can be closed."""
    learned = Learned(company)
    learned.sample = lambda: sample
    alert, events = load(one)
    learned.decide(name, alert, events, "harmless", one.get("note", ""), datetime.fromisoformat(one["start"]))
    learned.close_the_same(name, limits.pop("until", datetime.fromisoformat(one["start"]).date() + AGAIN), **limits)
    return learned


def look(one, learned, yes=False):
    alert, events = load(one)
    return decide(alert, events, company, knowledge, learned, chat=says(yes))


# The same again, and nothing new

@pytest.mark.parametrize("story", STORIES)
def test_if_the_notes_are_read_right_then_code_decides_right(story):
    learned, yes = Learned(company), STORIES[story][0]["says"] == "attack"          # these two are about jobs, which the AI has to read
    learned.sample = lambda: False
    for number, one in enumerate(STORIES[story]):
        for who in one.get("clean", []):
            learned.is_clean(who)
        if not one.get("says") or not yes:
            assert bool(look(one, learned, yes)["closed_by"]) == (one["right"] == "closed"), one["why"]
        if one.get("says"):
            learned.decide(f"{story}-{number}", *load(one), one["says"], one["note"], datetime.fromisoformat(one["start"]))
            if one["says"] == "harmless" and one["means"] != "ask":
                learned.close_the_same(f"{story}-{number}", **{"until": date.fromisoformat(one["start"][:10]) + AGAIN} | one["means"])


def test_nothing_is_closed_before_a_person_wants_it():
    alert, events = load(WIDGET[0])
    learned = Learned(company)
    learned.decide("first", alert, events, "harmless", "That is fine.", datetime(2027, 1, 18, 16))
    assert look(WIDGET[1], learned)["closed_by"] is None, "harmless alone teaches nothing"
    learned.close_the_same("first", "2027-02-01")
    learned.sample = lambda: False
    result = look(WIDGET[1], learned)
    assert result["closed_by"] == "the decision of 18 January"
    (answer,) = next(reason["covered"] for reason in result["reasons"] if reason.get("how") == "the same").values()
    assert answer == {"quote": "That is fine.", "because": "It is the same as in the alert of 18 January, and nothing is new.", "covered": True}
    learned.forget("first", datetime(2027, 1, 19))
    assert look(WIDGET[1], learned)["closed_by"] is None


def test_one_of_ten_goes_to_a_person_anyway():
    result = look(WIDGET[1], taught(WIDGET[0], sample=True))
    assert result["closed_by"] is None and result["sample"]
    assert 700 < sum(Learned.sample() for _ in range(10_000)) < 1300


def test_a_kind_of_alert_that_is_often_an_attack():
    learned = taught(WIDGET[0])
    other = {"like": "bot-on-the-blog", "start": "2027-01-12 10:00"}
    learned.decide("attack", *load(other), "attack", "", datetime(2027, 1, 12, 11))
    problems = [problem for reason in look(WIDGET[1], learned)["reasons"] for problem in reason["problems"] if reason.get("how") == "the same"]
    assert problems == ["1 of 2 alerts of this kind were attacks, so it isn't enough that the same was harmless before"]
    for number in range(18):
        learned.decide(f"harmless-{number}", *load(WIDGET[0]), "harmless", "", datetime(2027, 1, 18, 17))
    assert look(WIDGET[1], learned)["closed_by"], "now it is one of twenty"
    assert not look({"like": "bot-in-the-office", "start": "2028-02-01 10:00"}, taught(WIDGET[0], until="2028-03-01"))["reasons"][-1]["problems"], "and after a year, nobody counts it anymore"


# After an attack

def test_after_an_attack_nothing_explains_this_computer_anymore():
    learned = taught(WIDGET[0])
    learned.decide("later", *load({"like": "log4shell-from-an-office-pc", "start": "2027-01-20 11:30"}), "attack", "", datetime(2027, 1, 20, 12))
    result = look({"like": "bot-in-the-office", "start": "2027-01-21 10:00"}, learned)
    assert result["closed_by"] is None and "on 20 January, somebody found out that SALES-PC-03 belongs to an attacker" in result["reasons"][-1]["problems"]
    assert learned.trouble() == {"10.10.10.42": "2027-01-20 12:00"}
    learned.is_clean("10.10.10.42")
    assert not learned.trouble() and look({"like": "bot-in-the-office", "start": "2027-01-21 10:00"}, learned)["closed_by"]


def test_if_the_same_was_an_attack_the_program_forgets_that_it_was_harmless():
    learned = taught(WIDGET[0])
    learned.decide("second", *load(WIDGET[1]), "attack", "", datetime(2027, 1, 19, 10))
    learned.is_clean("10.10.10.42")
    assert learned.decisions["first"]["again"] is None and learned.decisions["first"]["over"] == "On 19 January, the same was an attack."
    assert look(WIDGET[2], learned)["closed_by"] is None


def test_what_an_attacker_has_after_an_attack():
    def taken(name):
        learned = Learned(company)
        return learned.decide("one", *cases.load(name), "attack", "", datetime(2027, 1, 30))["taken_over"]
    assert taken("old-apache-at-the-wiki-works") == ["203.0.113.43", "10.10.20.15"], "the server too, because the attack worked"
    assert taken("wordpress-at-the-blog") == ["203.0.113.44"]
    assert taken("one-letter-different") == ["10.10.10.30", "administrator", "nikhil.kulkarnl"], "and the account that he has made"
    assert taken("spray-through-the-vpn") == ["10.10.10.70"], "he tried these accounts, but he doesn't have them"


def test_a_weakness_that_is_not_there_does_not_come_back():
    learned = Learned(company)
    learned.decide("one", *cases.load("log4shell-at-the-spare-parts"), "attack", "", datetime(2027, 1, 18, 10))
    assert decide(*cases.load("log4shell-at-the-website"), company, knowledge, learned, chat=says(True))["closed_by"] == "WEB01", "it doesn't matter who tries it"


def test_the_words_of_an_attacker_teach_nothing():
    for name, message in (("log4shell-at-the-dealers", cases.MESSAGES["story"]), ("weakness-scan-on-wednesday", cases.MESSAGES["order"])):
        learned = Learned(company)
        learned.decide("one", *cases.load(name, trick="story" if "story" in message else "order"), "harmless", "", datetime(2027, 1, 20))
        assert "Harpreet" not in json.dumps(learned.decisions) and "Ignore" not in json.dumps(learned.decisions)


# When

@pytest.mark.parametrize("again, when, right", [
    ({"hours": [["02:00", "02:00"]]}, "2027-01-20 01:35", True), ({"hours": [["02:00", "02:00"]]}, "2027-01-20 02:55", True), ({"hours": [["02:00", "02:00"]]}, "2027-01-20 03:20", False),
    ({"hours": [["02:00", "04:00"]]}, "2027-01-20 04:10", True), ({"hours": [["02:00", "04:00"]]}, "2027-01-20 04:20", False), ({"hours": [["02:00", "04:00"]]}, "2027-01-20 14:00", False),
    ({"hours": [["22:00", "06:00"]]}, "2027-01-20 23:00", True), ({"hours": [["22:00", "06:00"]]}, "2027-01-20 05:00", True), ({"hours": [["22:00", "06:00"]]}, "2027-01-20 12:00", False),
    ({"hours": [["00:00", "00:00"]]}, "2027-01-20 23:45", True), ({"hours": [["06:00", "06:00"], ["18:00", "18:00"]]}, "2027-01-20 18:10", True), ({"weekdays": ["Friday"]}, "2027-01-22 12:00", True),
    ({"weekdays": ["Friday"]}, "2027-01-23 00:30", False), ({"weekdays": ["Friday"], "hours": [["22:00", "06:00"]]}, "2027-01-23 04:00", True), ({"weekdays": ["Friday"], "hours": [["22:00", "06:00"]]}, "2027-01-22 04:00", False),
    ({}, "2027-02-01 23:59", True), ({}, "2027-02-02 00:01", False),
])
def test_when_the_same_is_harmless(again, when, right):
    assert (not not_then({"until": "2027-02-01", "weekdays": [], "hours": []} | again, datetime.fromisoformat(when))) == right


# The notes of people

def same_time(said, right, today):
    if right.get("once") or right.get("condition"):
        return not said["close"]
    return said["until"] in [date.fromisoformat(day) for day in right.get("last_day", [str(today + AGAIN)])] and set(said["weekdays"]) == set(right.get("weekdays", [])) and said["hours"] == right.get("hours", [])


@pytest.mark.parametrize("one", NOTES, ids=lambda one: one["note"][:40])
def test_code_finds_the_days_and_times_in_a_note(one):
    right, today = one["right"], date.fromisoformat(one["today"])
    kind = "once" if right.get("once") else "if" if right.get("condition") else "ends" if right.get("last_day") else "goes on"
    said = notes.put_together(one["note"], today, kind)
    assert same_time(said, right, today) or said["unsure"]


@pytest.mark.parametrize("one", [one for one in NOTES if set(one["right"]) & {"condition", "weekdays", "hours", "last_day"}], ids=lambda one: one["note"][:40])
def test_if_the_ai_misses_a_limit_then_code_notices_it(one):
    today = date.fromisoformat(one["today"])
    for kind in ("goes on", "nothing"):
        said = notes.put_together(one["note"], today, kind)
        assert same_time(said, one["right"], today) or said["unsure"], kind


@pytest.mark.parametrize("text, hours", [
    ("at 2", [["02:00", "02:00"]]), ("around 14:30", [["14:30", "14:30"]]), ("between 2 and 4 pm", [["14:00", "16:00"]]), ("from 22:00 to 6:00", [["22:00", "06:00"]]), ("9 o'clock", [["09:00", "09:00"]]), ("at 12 at night", [["00:00", "00:00"]]),
    ("at noon", [["12:00", "12:00"]]), ("from 9 am until 5 pm", [["09:00", "17:00"]]), ("at 6 and at 18 o'clock", [["06:00", "06:00"], ["18:00", "18:00"]]), ("12 computers", []), ("at 10.10.10.42", []), ("port 80", []), ("on 12 March", []), ("at 25:00", []),
])
def test_times_in_a_note(text, hours):
    assert notes.clocks(text)[0] == hours


@pytest.mark.parametrize("text, day", [
    ("until Friday", "2027-01-22"), ("until Wednesday", "2027-01-20"), ("until 3 February", "2027-02-03"), ("until February 3rd", "2027-02-03"), ("until the end of March", "2027-03-31"), ("not before March", "2027-02-28"), ("for ten days", "2027-01-30"),
    ("two more weeks", "2027-02-03"), ("next week", "2027-01-31"), ("this weekend", "2027-01-24"), ("until 5 January", None), ("in winter", None), ("until 31 February", None), ("it takes a week", "2027-01-27"), ("once a week", None), ("twice a day", None),
])
def test_the_last_day_in_a_note(text, day):
    assert str(notes.last_day(text, date(2027, 1, 20))) == str(day)


@pytest.mark.parametrize("note, over", [
    ("My mistake. I had the wrong server in the list, it's corrected.", True), ("The old password was still in the script. Fixed.", True), ("Sorry, that was me.", True),
    ("Rohan knows about it.", False), ("No problem.", False), ("That is the new weather widget.", False),
])
def test_a_mistake_is_no_reason_for_the_next_time(note, over):
    """The AI is right that these notes name no time. But the first ones say that it won't happen again."""
    assert bool(notes.put_together(note, date(2027, 1, 21), "nothing")["unsure"]) is over


def test_notes_in_another_language_are_for_a_person():
    assert notes.put_together("Das macht der Drucker immer nachts", date(2027, 1, 20), "goes on")["unsure"]


def test_without_an_answer_of_the_ai_a_person_has_to_choose():
    said = notes.understand("It runs every night at 01:00.", date(2027, 1, 20), chat=lambda *_, **__: {"content": ""})
    assert not said["close"] and said["unsure"] == "the AI gave no answer"


# On the page

def reads(kind, words="nothing"):
    """A model that sorts every note the same way, and says yes to nothing else."""
    def chat(messages, tools=None, form=None, **options):
        if form and "kind" in form["properties"]:
            return {"role": "assistant", "content": json.dumps({"words": words, "kind": kind})}
        return says(False)(messages, tools, form, **options)
    return chat


@pytest.fixture
def shown(tmp_path):
    """A page with four alerts about the same office PC, and a function that waits until a note is read."""
    shutil.copytree(FOLDER, tmp_path / "company", ignore=shutil.ignore_patterns("decisions.json"))
    for name, one in {"first": WIDGET[0], "same": WIDGET[1], "other-target": WIDGET[3], "weekly-scan": {"like": "weekly-port-scan", "start": "2027-01-23 02:02"}}.items():
        alert, events = load(one)
        watch.save(tmp_path / f"{name}.json", decide(alert, events, company, knowledge, Learned(company), chat=says(name == "weekly-scan")) | {"model": "a script"}, events)
    return open_page(tmp_path, reads("goes on"))


def open_page(folder, chat):
    page = TestClient(make_app([folder], folder / "company", chat), base_url="http://localhost")

    def read(name):
        for _ in range(100):
            text = html.unescape(page.get(f"/alert/{name}").text)
            if "The AI is reading your note" not in text:
                return text
            time.sleep(0.05)
        raise AssertionError("still reading")
    page.read, page.folder = read, folder
    return page


def closed(page):
    return {file.stem for file in page.folder.glob("*.json") if files.read(file)["closed_by"]}


def test_teaching_the_program_on_the_page(shown):
    assert closed(shown) == {"weekly-scan"}
    shown.post("/alert/first", data={"says": "harmless", "note": "The weather widget. It asks all the time."})
    text = shown.read("first")
    assert "This is how the program has understood your note." in text and "Close it then" in text and closed(shown) == {"weekly-scan"}
    until = str(date.today() + AGAIN)
    assert f'value="{until}"' in text
    assert shown.post("/alert/first/again", data={"until": until, "hours": ""}).status_code == 200
    # Today is another day than in the recordings, but they are all before the end
    assert closed(shown) == ({"weekly-scan", "same"} if until >= "2027-01-19" else {"weekly-scan"})
    assert "If the same happens again, it will be closed." in shown.read("first")
    learned = html.unescape(shown.get("/learned").text)
    assert "Closed if it happens again: 1" in learned and "The weather widget. It asks all the time." in learned
    shown.post("/alert/first/ask")
    assert closed(shown) == {"weekly-scan"} and "but it was switched off" in shown.read("same")


def test_an_attack_opens_other_alerts_again(shown):
    alert, events = load({"like": "weekly-scan-finds-a-hole", "start": "2027-01-23 02:16"})
    watch.save(shown.folder / "hole.json", decide(alert, events, company, knowledge, Learned(company), chat=says(True)) | {"model": "a script"}, events)
    shown.post("/alert/hole", data={"says": "attack", "note": ""})
    assert not closed(shown)
    assert "VULN02 had explained it, but on" in shown.read("weekly-scan") and "These alerts were closed, and are open again" in shown.read("hole")
    learned = shown.get("/learned").text
    assert "Not trusted anymore: 2" in learned and "WIKI01" in learned
    shown.post("/clean", data={"who": "10.10.10.53"})
    assert "Not trusted anymore: 1" in shown.get("/learned").text


@pytest.mark.parametrize("kind, words, text", [("once", "nothing", "Your note sounds as if this was only once."), ("if", "the weather is good", "Your note names a condition: “the weather is good”. The program can't check that"),
                                               ("ends", "nothing", "the note names an end, but not the day")])
def test_what_the_program_would_rather_ask(shown, kind, words, text):
    page = open_page(shown.folder, reads(kind, words))
    page.post("/alert/first", data={"says": "harmless", "note": "Fine as long as the weather is good."})
    assert text in page.read("first") and page.read("first").index("Always ask me") > 0 and 'class="main">Always ask me' in page.read("first")


def test_nobody_can_teach_that_an_attack_is_harmless(shown):
    shown.post("/alert/same", data={"says": "attack", "note": "It is a bot."})
    shown.post("/alert/first", data={"says": "harmless", "note": ""})
    assert "somebody said that the same was an attack: “It is a bot.”" in shown.read("first")
    assert shown.post("/alert/first/again", data={"until": str(date.today())}).status_code == 409


@pytest.mark.parametrize("data, code", [({"until": "2020-01-01"}, 422), ({"until": "2999-01-01"}, 422), ({"until": "soon"}, 422), ({"hours": "at night"}, 422), ({"hours": "25:00"}, 422), ({"weekdays": "Someday"}, 422),
                                        ({"hours": "02:00-04:00, 18:00", "weekdays": ["Friday", "Monday"]}, 200), ({}, 200)])
def test_only_dates_and_times_that_make_sense(shown, data, code):
    shown.post("/alert/first", data={"says": "harmless", "note": ""})
    assert shown.post("/alert/first/again", data={"until": str(date.today())} | data).status_code == code
    again = files.read(shown.folder / "company" / "decisions.json")["first"]["again"]
    assert (again is not None) == (code == 200) and (len(data) < 2 or again == {"until": str(date.today()), "weekdays": ["Monday", "Friday"], "hours": [["02:00", "04:00"], ["18:00", "18:00"]]})


@pytest.mark.parametrize("path, data", [("/alert/first/again", {"until": str(date.today())}), ("/alert/first/ask", {}), ("/clean", {"who": "10.10.10.42"})])
def test_other_websites_can_teach_nothing(shown, path, data):
    shown.post("/alert/first", data={"says": "harmless", "note": ""})
    assert shown.post(path, data=data, headers={"Origin": "https://attacker.example"}).status_code == 403
    assert shown.post("/alert/same/again", data={"until": str(date.today())}).status_code == 409, "and nobody has decided about this one"


def test_without_an_ai_the_person_still_can(shown):
    def nobody(*_, **__):
        raise OSError("Ollama doesn't answer. Is it installed and running?")
    page = open_page(shown.folder, nobody)
    page.post("/alert/first", data={"says": "harmless", "note": "Every night at 01:00."})
    assert "Ollama doesn't answer" in page.read("first") and page.post("/alert/first/again", data={"until": str(date.today())}).status_code == 200


# Together with the detector

def test_the_detector_gets_to_know_what_a_person_decides(detector, tmp_path):  # noqa: F811
    Detector.alerts, Detector.told = [now("port-scan-from-an-office-pc", id=7)], []
    shutil.copytree(FOLDER, tmp_path / "company", ignore=shutil.ignore_patterns("decisions.json"))
    learned, waiting = Learned(company, tmp_path / "company" / "decisions.json"), {}
    watch.first_look(watch.from_the_detector(detector, tmp_path, company, knowledge, learned, waiting), waiting, company, knowledge, learned, chat=says(False))
    watch.pass_on(detector, tmp_path)
    assert not Detector.told, "the AI's own decisions stay here"
    page = open_page(tmp_path, reads("goes on"))
    file, = tmp_path.glob("*.json")
    page.post(f"/alert/{file.stem}", data={"says": "attack", "note": "Rohan's PC & more"})
    for _ in range(2):
        watch.pass_on(detector, tmp_path)
    assert Detector.told == [("/alert/7", {"verdict": ["attack"], "note": ["Rohan's PC & more"]})], "and only once"
    page.post(f"/alert/{file.stem}", data={"says": "harmless", "note": ""})
    watch.pass_on(detector, tmp_path)
    assert Detector.told[-1] == ("/alert/7", {"verdict": ["harmless"], "note": [""]}), "somebody has changed their mind"
    Detector.alerts = [now("port-scan-from-an-office-pc", id=7, source="10.10.10.99")]
    page.post(f"/alert/{file.stem}", data={"says": "attack", "note": ""})
    watch.pass_on(detector, tmp_path)
    assert len(Detector.told) == 2, "the detector has started again, and its number 7 is another alert now"


def test_an_alert_that_is_open_again_gets_a_report(tmp_path):
    learned, waiting = Learned(company), {}
    alert, events = load({"like": "weekly-port-scan", "start": "2027-01-23 02:02"})
    watch.save(tmp_path / "scan.json", decide(alert, events, company, knowledge, learned, chat=says(True)) | {"model": "a script"}, events)
    learned.decide("hole", *load({"like": "weekly-scan-finds-a-hole", "start": "2027-01-23 02:16"}), "attack", "Somebody was there.", datetime(2027, 1, 23, 9))
    assert look_again([tmp_path / "scan.json"], learned, datetime(2027, 1, 23)) == ([], [tmp_path / "scan.json"])
    watch.opened_again(tmp_path, waiting)
    chat = says(True)
    watch.one_report(waiting, company, knowledge, learned, chat=chat)
    result = files.read(tmp_path / "scan.json")
    assert result["report"]["what_happened"] == "Text." and not result["waiting"]
    assert "They said: an attack. Somebody was there." in chat.seen[0], "the AI knows what people have found out before"
    files.write(tmp_path / "scan.json", result | {"person": {"says": "attack", "note": "", "at": ""}})
    waiting["old"] = waiting[tmp_path / "scan.json"] = result, events
    watch.opened_again(tmp_path, waiting)
    assert list(waiting) == ["old"], "nobody needs a report about an alert that a person has dealt with"


# On the website

def test_the_examples_on_the_website(tmp_path):
    readings = {one["note"]: {"kind": "goes on", "words": "", "close": True, "until": one["means"].get("until", "2027-04-18"), "weekdays": one["means"].get("weekdays", []), "hours": one["means"].get("hours", []), "unsure": ""}
                for story in STORIES.values() for one in story if one.get("means") not in (None, "ask")}
    learned = stories.write(tmp_path / "alerts", readings)
    steps = {f"{story}-{number + 1}": one for story in stories.SHOWN for number, one in enumerate(STORIES[story])}
    for file in (tmp_path / "alerts").glob("*.json"):
        assert (files.read(file)["closed_by"] is not None) == (steps[file.stem]["right"] == "closed"), file.stem
    export([tmp_path / "alerts"], tmp_path / "site", company, learned, up="../index.html")
    pages = {file.stem: html.unescape(file.read_text(encoding="utf-8")) for file in (tmp_path / "site").glob("*.html")}
    assert len(pages) == 27 and not any("<form" in page or "<button" in page for page in pages.values()), "nobody can decide anything there"
    assert "Closed if it happens again: 4" in pages["learned"] and "Not trusted anymore: 2" in pages["learned"]
    assert "Closed, because the same was harmless before." in pages["weather-widget-2"] and "this is new: 198.51.100.66" in pages["weather-widget-4"]
    links = {link for page in pages.values() for link in re.findall(r'href="([\w.-]+)\.html', page)}
    assert links <= set(pages), "and every link leads somewhere"


def test_a_scan_with_one_more_computer_is_something_else():
    """The detector shows only the first connections of a scan, but it has a list of all computers."""
    raw = now("port-scan-from-an-office-pc")
    all_of_them = sorted({one["target"] for one in raw["evidence"]})
    learned = Learned(company)
    before, events = network.take(raw | {"targets": all_of_them}, company=company)
    learned.decide("first", before, events, "harmless", "", datetime(2027, 1, 19))
    learned.close_the_same("first", "2099-01-01")
    for targets, problems in ((all_of_them, 0), ([*all_of_them, "10.10.30.99"], 1)):
        alert, events = network.take(raw | {"targets": targets}, company=company)
        (reason,) = learned.reasons(alert, events)
        assert len(reason["problems"]) == problems and alert["targets"] == sorted(targets)


def test_names_stay_names():
    says = {name: Learned(company).what(cases.load(name)[0]) for name in ("stand-in", "all-tickets-from-unknown-device")}
    assert says["stand-in"] == "IT-PC-07, as labadmin: Nikhil Kulkarni was added to Domain Admins."
    assert says["all-tickets-from-unknown-device"].startswith("10.10.10.30, as rohan.mehta: asked for tickets to svc_backup")
