"""The page where a person sees every alert, what the AI made of it and why, and has the last word.

    python -m analyst.page                  shows the alerts of the last measurement
    python -m analyst.page --alerts alerts  shows the alerts that analyst.watch has collected
    python -m analyst.page --export site    writes the pages into a folder, to publish them
"""
import argparse
import pathlib
import shutil
from datetime import datetime, timedelta

import jinja2
import uvicorn
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import files, network
from .cases import CASES, NETWORK
from .company import FOLDER, Company
from .knowledge import Knowledge

WEB = pathlib.Path(__file__).parent / "web"
# The page needs nothing from anywhere else, so the browser doesn't have to allow it. What an attacker wrote into a log can't run then
SAFE = {"Content-Security-Policy": "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
TEMPLATE = jinja2.Environment(loader=jinja2.FileSystemLoader(WEB), autoescape=True, trim_blocks=True, lstrip_blocks=True).get_template("page.html")


KNOWLEDGE = Knowledge()


def read(folders, company):
    """Every alert in the folders, one JSON file each."""
    alerts = {}
    for file in (file for folder in folders for file in folder.glob("*.json")):
        alert = files.read(file)
        case = (CASES | NETWORK).get(file.stem, {})
        address, targets = alert["alert"]["src"], alert["alert"].get("targets", [])
        name = company.computers.get(address, (None,))[0]
        computer = f"{name} ({address})" if name else network.who(address, company) if targets else f"{address}, an unknown computer"
        alerts[file.stem] = alert | {"id": file.stem, "title": case.get("title"), "truth": case.get("truth"), "why": case.get("why"), "first": datetime.fromisoformat(alert["alert"]["first_seen"]),
                                     "computer": computer, "target": f"{len(targets)} computers" if len(targets) > 2 else " and ".join(network.who(one, company) for one in targets)}
    return dict(sorted(alerts.items(), key=lambda item: item[1]["first"]))


def related(this, alerts):
    """The other alerts about the same computers, from twelve hours before to twelve hours after. Together, they are often one attack."""
    def computers(alert):
        return {alert["alert"]["src"], *(alert["alert"].get("targets", []) if len(alert["alert"].get("targets", [])) < 4 else [])}
    return [other for other in alerts.values() if other["id"] != this["id"] and computers(other) & computers(this) and abs(other["first"] - this["first"]) < timedelta(hours=12)]


def draw(alerts, this=None, link="/alert/{}".format, home="/", static="/static"):
    waiting = [alert for alert in alerts.values() if not alert["closed_by"]]
    closed = [alert for alert in alerts.values() if alert["closed_by"]]
    techniques = [KNOWLEDGE.techniques[number] for number in this.get("report", {}).get("techniques", []) if number in KNOWLEDGE.techniques] if this else []
    ruled_out = [reason for reason in this["reasons"] if reason["problems"] and "covered" not in reason] if this else []
    known = [alert for alert in alerts.values() if alert["truth"]]
    missed = [alert for alert in known if alert["truth"] == "attack" and alert["closed_by"]]
    left = [alert for alert in known if alert["truth"] == "harmless" and not alert["closed_by"]]
    return TEMPLATE.render(known=known, missed=missed, left=left, waiting=waiting, closed=closed, this=this, related=related(this, alerts) if this else [], ruled_out=ruled_out, techniques=techniques, names={number: one["name"] for number, one in KNOWLEDGE.techniques.items()} if techniques else {}, link=link, home=home, static=static)


def export(folders, to, company):
    """The same pages as plain files, for a website that only shows them."""
    alerts, look = read(folders, company), {"link": "{}.html".format, "home": "index.html", "static": "static"}
    shutil.copytree(WEB / "static", to / "static", dirs_exist_ok=True)
    for name, alert in {"index": None, **alerts}.items():
        (to / f"{name}.html").write_text(draw(alerts, alert, **look), encoding="utf-8")


def make_app(folders, written=FOLDER):
    company = Company(written)
    app = FastAPI(title="AI SOC analyst")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])        # not for other websites
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")

    @app.middleware("http")
    async def protect(request: Request, go_on):
        answer = await go_on(request)
        answer.headers.update(SAFE)
        return answer

    @app.get("/", response_class=HTMLResponse)
    def everything():
        return draw(read(folders, company))

    @app.get("/alert/{name}", response_class=HTMLResponse)
    def one(name: str):
        alerts = read(folders, company)
        if name not in alerts:
            raise HTTPException(404, "There is no alert with this name.")
        return draw(alerts, alerts[name])

    @app.post("/alert/{name}")
    def decide(name: str, says: str = Form(pattern="^(attack|harmless)$"), note: str = Form("", max_length=2000),
               sec_fetch_site: str = Header("same-origin"), origin: str = Header(""), host: str = Header("")):
        if sec_fetch_site != "same-origin" or (origin and origin.partition("://")[2] != host):          # old browsers only say the second
            raise HTTPException(403, "Only this page can save a decision.")
        if name not in read(folders, company):
            raise HTTPException(404, "There is no alert with this name.")
        file = next(folder / f"{name}.json" for folder in folders if (folder / f"{name}.json").exists())
        files.write(file, files.read(file) | {"person": {"says": says, "note": note.strip(), "at": f"{datetime.now():%Y-%m-%d %H:%M}"}})
        return RedirectResponse(f"/alert/{name}", status_code=303)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", type=pathlib.Path, nargs="+", default=[pathlib.Path("results/gemma4-e4b-cases"), pathlib.Path("results/qwen3.5-4b-network")])
    parser.add_argument("--company", type=pathlib.Path, default=FOLDER, help="the folder with what your company has written down")
    parser.add_argument("--export", type=pathlib.Path, help="write the pages into this folder instead")
    args = parser.parse_args()
    if args.export:
        export(args.alerts, args.export, Company(args.company))
    else:
        uvicorn.run(make_app(args.alerts, args.company), host="127.0.0.1", port=8080, use_colors=False)     # Command Prompt shows colours as odd characters
