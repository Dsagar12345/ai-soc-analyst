"""The page where a person sees every alert, what the AI made of it and why, and has the last word.

    python -m analyst.page                  shows the alerts of the last measurement
    python -m analyst.page --alerts alerts  shows the alerts that analyst.watch has collected
    python -m analyst.page --export site    writes the pages into a folder, to publish them
"""
import argparse
import json
import pathlib
import shutil
from datetime import datetime

import jinja2
import uvicorn
from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .cases import CASES
from .company import Company

WEB = pathlib.Path(__file__).parent / "web"
TEMPLATE = jinja2.Environment(loader=jinja2.FileSystemLoader(WEB), autoescape=True, trim_blocks=True, lstrip_blocks=True).get_template("page.html")


def read(folder):
    """Every alert in the folder, one JSON file each."""
    alerts, company = {}, Company()
    for file in folder.glob("*.json"):
        alert = json.loads(file.read_text(encoding="utf-8"))
        case = CASES.get(file.stem, {})
        address = alert["alert"]["src"]
        name = company.computers.get(address, (None,))[0]
        alerts[file.stem] = alert | {"id": file.stem, "title": case.get("title"), "truth": case.get("truth"), "why": case.get("why"),
                                     "first": datetime.fromisoformat(alert["alert"]["first_seen"]), "computer": f"{name} ({address})" if name else f"{address}, an unknown computer"}
    return dict(sorted(alerts.items(), key=lambda item: item[1]["first"]))


def draw(alerts, this=None, link="/alert/{}".format, home="/", static="/static"):
    waiting = [alert for alert in alerts.values() if not alert["closed_by"]]
    closed = [alert for alert in alerts.values() if alert["closed_by"]]
    ruled_out = [reason for reason in this["reasons"] if reason["problems"] and "covered" not in reason] if this else []
    known = [alert for alert in alerts.values() if alert["truth"]]
    missed = [alert for alert in known if alert["truth"] == "attack" and alert["closed_by"]]
    left = [alert for alert in known if alert["truth"] == "harmless" and not alert["closed_by"]]
    return TEMPLATE.render(known=known, missed=missed, left=left, waiting=waiting, closed=closed, this=this, ruled_out=ruled_out, link=link, home=home, static=static)


def export(folder, to):
    """The same pages as plain files, for a website that only shows them."""
    alerts, look = read(folder), {"link": "{}.html".format, "home": "index.html", "static": "static"}
    shutil.copytree(WEB / "static", to / "static", dirs_exist_ok=True)
    for name, alert in {"index": None, **alerts}.items():
        (to / f"{name}.html").write_text(draw(alerts, alert, **look), encoding="utf-8")


def make_app(folder):
    app = FastAPI(title="AI SOC analyst")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])        # not for other websites
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")

    @app.get("/", response_class=HTMLResponse)
    def everything():
        return draw(read(folder))

    @app.get("/alert/{name}", response_class=HTMLResponse)
    def one(name: str):
        alerts = read(folder)
        if name not in alerts:
            raise HTTPException(404, "There is no alert with this name.")
        return draw(alerts, alerts[name])

    @app.post("/alert/{name}")
    def decide(name: str, says: str = Form(pattern="^(attack|harmless)$"), note: str = Form(""), sec_fetch_site: str = Header("same-origin")):
        if sec_fetch_site != "same-origin":
            raise HTTPException(403, "Only this page can save a decision.")
        if name not in read(folder):
            raise HTTPException(404, "There is no alert with this name.")
        file = folder / f"{name}.json"
        alert = json.loads(file.read_text(encoding="utf-8"))
        alert["person"] = {"says": says, "note": note.strip(), "at": f"{datetime.now():%Y-%m-%d %H:%M}"}
        file.write_text(json.dumps(alert, indent=1, ensure_ascii=False), encoding="utf-8")
        return RedirectResponse(f"/alert/{name}", status_code=303)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", type=pathlib.Path, default=pathlib.Path("results/gemma4-e4b-cases"))
    parser.add_argument("--export", type=pathlib.Path, help="write the pages into this folder instead")
    args = parser.parse_args()
    if args.export:
        export(args.alerts, args.export)
    else:
        uvicorn.run(make_app(args.alerts), host="127.0.0.1", port=8080, use_colors=False)     # Command Prompt shows colours as odd characters
