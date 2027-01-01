"""The page where a person sees every alert, what the AI made of it and why, and has the last word.

    python -m analyst.page                  shows the alerts of the last measurement
    python -m analyst.page --alerts alerts  shows the alerts that analyst.watch has collected
    python -m analyst.page --export site    writes the pages into a folder, to publish them
"""
import argparse
import pathlib
import re
import shutil
import tempfile
import threading
from calendar import day_name
from collections import Counter
from datetime import date, datetime, timedelta

import jinja2
import uvicorn
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import files, model, network, notes, stories
from .cases import CASES, NETWORK
from .company import FOLDER, Company
from .knowledge import Knowledge
from .learned import AGAIN, YEAR, Learned, the_day
from .work import closing, look_again

WEB, RESULTS = pathlib.Path(__file__).parent / "web", pathlib.Path("results")
# The page needs nothing from anywhere else, so the browser doesn't have to allow it. What an attacker wrote into a log can't run then
SAFE = {"Content-Security-Policy": "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin"}         # with "no-referrer", a browser doesn't even tell this page where a click comes from
TEMPLATES = jinja2.Environment(loader=jinja2.FileSystemLoader(WEB), autoescape=True, trim_blocks=True, lstrip_blocks=True)
TEMPLATES.filters["the_day"] = the_day
KNOWLEDGE = Knowledge()
HOURS = r"\s*(\d\d:\d\d(\s*-\s*\d\d:\d\d)?(\s*,\s*|\s*$))*"          # 02:00-04:00, 18:00


def read(folders, company):
    """Every alert in the folders, one JSON file each."""
    alerts = {}
    for file in (file for folder in folders for file in folder.glob("*.json")):
        alert = files.read(file)
        case = (CASES | NETWORK).get(file.stem, {})
        address, targets = alert["alert"]["src"], alert["alert"].get("targets", [])
        name = company.computers.get(address, (None,))[0]
        computer = f"{name} ({address})" if name else network.who(address, company) if targets else f"{address}, an unknown computer"
        alerts[file.stem] = alert | {"id": file.stem, "title": case.get("title"), "truth": case.get("truth"), "why": case.get("why", alert.get("why")), "first": datetime.fromisoformat(alert["alert"]["first_seen"]),
                                     "computer": computer, "target": f"{len(targets)} computers" if len(targets) > 2 else " and ".join(network.who(one, company) for one in targets)}
    return dict(sorted(alerts.items(), key=lambda item: item[1]["first"]))


def related(this, alerts):
    """The other alerts about the same computers, from twelve hours before to twelve hours after. Together, they are often one attack."""
    def computers(alert):
        return {alert["alert"]["src"], *(alert["alert"].get("targets", []) if len(alert["alert"].get("targets", [])) < 4 else [])}
    return [other for other in alerts.values() if other["id"] != this["id"] and computers(other) & computers(this) and abs(other["first"] - this["first"]) < timedelta(hours=12)]


def draw(alerts, this=None, learned=None, link="/alert/{}".format, page="page.html", **look):
    learned = learned or Learned()
    look = {"home": "/", "static": "/static", "learned_page": "/learned", "only_shown": False} | look
    decided = [alert for alert in alerts.values() if alert.get("person")]
    waiting = [alert for alert in alerts.values() if not alert["closed_by"] and not alert.get("person")]
    closed = [alert for alert in alerts.values() if alert["closed_by"] and not alert.get("person")]
    known = [alert for alert in alerts.values() if alert["truth"]]
    lists = {"waiting": waiting, "closed": closed, "decided": decided, "known": known, "missed": [alert for alert in known if alert["truth"] == "attack" and alert["closed_by"]],
             "left": [alert for alert in known if alert["truth"] == "harmless" and not alert["closed_by"]]}
    today = date.today()
    return TEMPLATES.get_template(page).render(**lists, **(about(this, alerts, learned) if this else {}), this=this, link=link, known_names=set(alerts), name_of=learned.names, weekdays=list(day_name), hours_pattern=HOURS,
                                               today=today, in_three_months=today + AGAIN, in_a_year=today + YEAR, **look)


def about(this, alerts, learned):
    """What the page of one alert shows, apart from the alert itself."""
    techniques = [KNOWLEDGE.techniques[number] for number in this.get("report", {}).get("techniques", []) if number in KNOWLEDGE.techniques]
    decision, attacks, every = learned.decisions.get(this["id"]), *learned.share(this["alert"])
    return {"related": related(this, alerts), "ruled_out": [reason for reason in this["reasons"] if reason["problems"] and "covered" not in reason], "techniques": techniques,
            "names": {number: one["name"] for number, one in KNOWLEDGE.techniques.items()} if techniques else {}, "reason": closing(this) if this["closed_by"] else None,
            "decision": decision, "attacks": attacks, "every": every, "before": learned.before(this["id"], this["alert"])[:5], "conflict": conflict(this, learned),
            "effect": [other for other in alerts.values() if decision and this["id"] in (other.get("closed_with"), other.get("opened_with"))]}


def conflict(this, learned):
    """An earlier decision that the same was an attack. Then nobody can teach the program that it is harmless."""
    alert, events = this["alert"], files.events(this)
    return next((decision for name, decision in learned.decisions.items() if name != this["id"] and decision["says"] == "attack" and learned.like(decision, alert) and not learned.new(decision, alert, events)), None)


def export(folders, to, company, learned=None, **more):
    """The same pages as plain files, for a website that only shows them."""
    alerts, look = read(folders, company), {"link": "{}.html".format, "home": "index.html", "static": "static", "learned_page": "learned.html" if learned else "", "only_shown": True} | more
    shutil.copytree(WEB / "static", to / "static", dirs_exist_ok=True)
    for name, alert in {"index": None, **alerts}.items():
        (to / f"{name}.html").write_text(draw(alerts, alert, learned, **look), encoding="utf-8")
    if learned:
        (to / "learned.html").write_text(draw_learned(alerts, learned, **look), encoding="utf-8")


def export_stories(to, company):
    """Some examples of what the program learns from people, next to the recorded alerts. The AI's part comes from the measurement."""
    results = [file for model in ("gemma4-e4b", "qwen3.5-4b") if (file := RESULTS / f"{model}-learning.json").exists()]
    if results:
        readings = {one["note"]: one["understood"] for one in files.read(results[0])["stories"] if one.get("understood")}
        with tempfile.TemporaryDirectory() as folder:
            learned = stories.write(folder, readings)
            export([pathlib.Path(folder)], to / "learning", company, learned, up="../index.html")
    return bool(results)


def draw_learned(alerts, learned, **look):
    """The page with everything that the program has learned from people."""
    closings = Counter(reason["decision"] for alert in alerts.values() if alert["closed_by"] and (reason := closing(alert)) and reason.get("how") == "the same")
    kinds = {(one["rule"], one["outside"]): learned.share({"rule": one["rule"], "sensor": "network", "src": one["src"], "first_seen": one["when"]}) for one in learned.decisions.values()}
    lessons = {name: one for name, one in learned.decisions.items() if one["again"]}
    return draw(alerts, learned=learned, page="learned.html", lessons=lessons, trouble=learned.trouble(), closings=closings, kinds=kinds, **look)


def make_app(folders, written=FOLDER, chat=model.chat):
    company, reading = Company(written), {}                   # which notes the AI is reading right now
    app = FastAPI(title="AI SOC analyst", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])        # not for other websites
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")

    @app.middleware("http")
    async def protect(request: Request, go_on):
        answer = await go_on(request)
        answer.headers.update(SAFE)
        return answer

    def from_this_page(sec_fetch_site: str = Header(""), origin: str = Header(""), host: str = Header("")):
        """A browser says where a click comes from, and no website can change that. Old browsers only say the origin, and other programs nothing."""
        if not (sec_fetch_site == "same-origin" if sec_fetch_site else not origin or origin.partition("://")[2] == host):
            raise HTTPException(403, "Only this page can save a decision.")

    def what_people_said():
        return Learned(company, pathlib.Path(written) / "decisions.json")

    def file_of(name):
        file = next((folder / f"{name}.json" for folder in folders if name in {file.stem for file in folder.glob("*.json")}), None)
        if not file:
            raise HTTPException(404, "There is no alert with this name.")
        return file

    def look(learned, name):
        """Applies a decision to the other alerts, and notes there which one it was."""
        near = datetime.fromisoformat(files.read(file_of(name))["alert"]["first_seen"])
        closed, opened = look_again([file for folder in folders for file in folder.glob("*.json")], learned, near)
        for some, note in ((closed, "closed_with"), (opened, "opened_with")):
            for file in some:
                files.write(file, files.read(file) | {"closed_with": None, "opened_with": None} | {note: name})

    @app.get("/", response_class=HTMLResponse)
    def everything():
        return draw(read(folders, company), learned=what_people_said())

    @app.get("/learned", response_class=HTMLResponse)
    def all_decisions():
        return draw_learned(read(folders, company), what_people_said())

    @app.get("/alert/{name}", response_class=HTMLResponse)
    def one(name: str):
        file_of(name)
        alerts = read(folders, company)
        return draw(alerts, alerts[name], what_people_said(), reading=name in reading)

    @app.post("/alert/{name}", dependencies=[Depends(from_this_page)])
    def decide(name: str, says: str = Form(pattern="^(attack|harmless)$"), note: str = Form("", max_length=2000)):
        file, learned, now = file_of(name), what_people_said(), datetime.now()
        result, note = files.read(file), note.strip()
        learned.decide(name, result["alert"], files.events(result), says, note, now)
        files.write(file, files.read(file) | {"person": {"says": says, "note": note, "at": f"{now:%Y-%m-%d %H:%M}"}})
        look(learned, name)
        if says == "harmless" and note:
            reading[name] = threading.Thread(target=read_note, args=(name, note, now.date()), daemon=True)
            reading[name].start()
        return RedirectResponse(f"/alert/{name}#decision", status_code=303)

    def read_note(name, note, today):
        try:
            what_people_said().change(name, understood=notes.understand(note, today, chat))
        except OSError as error:
            what_people_said().change(name, understood=notes.put_together(note, today, "") | {"unsure": str(error).rstrip(".")})
        finally:
            reading.pop(name, None)

    @app.post("/alert/{name}/again", dependencies=[Depends(from_this_page)])
    def close_the_same(name: str, until: date = Form(), hours: str = Form("", max_length=200, pattern=f"^{HOURS}$"), weekdays: list[str] = Form([])):
        file, learned, today = file_of(name), what_people_said(), date.today()
        decision = learned.decisions.get(name)
        if not decision or decision["says"] != "harmless":
            raise HTTPException(409, "Somebody has to say first that this alert is harmless.")
        if not today <= until <= today + YEAR or not set(weekdays) <= set(day_name):
            raise HTTPException(422, "This has to end within a year.")
        if conflict({"id": name} | files.read(file), learned):
            raise HTTPException(409, "Somebody has said that the same was an attack.")
        clocks = [re.findall(r"\d\d:\d\d", one) for one in hours.split(",") if one.strip()]
        try:
            clocks = [[f"{datetime.strptime(clock, '%H:%M'):%H:%M}" for clock in (one[0], one[-1])] for one in clocks]
        except ValueError as error:
            raise HTTPException(422, "A time looks like 02:00 or 02:00-04:00.") from error
        learned.close_the_same(name, until, [day for day in day_name if day in weekdays], clocks)
        look(learned, name)
        return RedirectResponse(f"/alert/{name}#decision", status_code=303)

    @app.post("/alert/{name}/ask", dependencies=[Depends(from_this_page)])
    def always_ask(name: str):
        learned = what_people_said()
        if name not in learned.decisions:
            raise HTTPException(404, "Nobody has decided about this alert.")
        learned.forget(name, datetime.now())
        look(learned, name)
        return RedirectResponse(f"/alert/{name}#decision", status_code=303)

    @app.post("/clean", dependencies=[Depends(from_this_page)])
    def is_clean(who: str = Form(max_length=200)):
        what_people_said().is_clean(who)
        return RedirectResponse("/learned", status_code=303)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", type=pathlib.Path, nargs="+", default=[RESULTS / "gemma4-e4b-cases", RESULTS / "gemma4-e4b-network"])
    parser.add_argument("--company", type=pathlib.Path, default=FOLDER, help="the folder with what your company has written down")
    parser.add_argument("--export", type=pathlib.Path, help="write the pages into this folder instead")
    args = parser.parse_args()
    if args.export:
        examples = export_stories(args.export, Company(args.company))
        export(args.alerts, args.export, Company(args.company), examples="learning/learned.html" if examples else "")
    else:
        uvicorn.run(make_app(args.alerts, args.company), host="127.0.0.1", port=8080, use_colors=False)     # Command Prompt shows colours as odd characters
