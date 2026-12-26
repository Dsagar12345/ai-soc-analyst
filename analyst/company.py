"""What the company knows about itself: its computers, its accounts and its planned changes."""
import csv
import pathlib
import re
from calendar import day_name, month_name
from dataclasses import dataclass
from datetime import datetime

FOLDER = pathlib.Path(__file__).parent.parent / "company"


@dataclass
class Change:
    number: str
    status: str
    start: datetime
    end: datetime
    asked_by: str
    systems: str
    text: str

    def __str__(self):
        same_day = self.start.date() == self.end.date()
        end = f"{self.end:%H:%M}" if same_day else f"{self.end:%a %d %b %H:%M}"
        return f"{self.number}, {self.status}, {self.start:%a %d %b %H:%M} to {end}, asked by {self.asked_by}, computers: {self.systems}. {self.text}"


class Company:
    def __init__(self, folder=FOLDER):
        def rows(name):
            with open(pathlib.Path(folder) / name, encoding="utf-8", newline="") as file:
                return [{key.replace(" ", "_"): value for key, value in row.items()} for row in csv.DictReader(file)]
        self.computers = {row["address"]: (row["name"], row["about"]) for row in rows("computers.csv")}
        self.machines = {row["name"] for row in rows("computers.csv") if row["used_by"] == "a program"}
        self.accounts = {row["account"]: row["about"] for row in rows("accounts.csv")}
        self.words = {word.lower().rstrip("s") for text in [*self.accounts.values(), *(name for name, _ in self.computers.values())] for word in re.findall(r"[\w-]+", text)} | {name.lower() for name in [*day_name, *month_name]}
        self.understood = {}                                  # what the AI has made of the notes about servers
        self.changes = {}
        for row in rows("changes.csv"):
            row |= {when: datetime.fromisoformat(row[when]) for when in ("start", "end")}
            self.changes[row["number"]] = Change(**row)

    def changes_on(self, day):
        return [change for change in self.changes.values() if change.start.date() <= day <= change.end.date()]
