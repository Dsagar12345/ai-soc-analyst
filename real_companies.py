"""Would it have been right to remember what people decided? Tries it on real decisions.

Microsoft has published a million real incidents from 6,100 companies, each with what the company's own people said
about it: https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction (Freitas and others, 2024).
All names are numbers there, but the same computer always has the same number in a company. So this program can play the two weeks again:
people decide about an incident, a day later their decision counts, and the same is closed the next time.

    pip install polars
    python real_companies.py --data somewhere       needs 1.5 GB of disk space and 8 GB of memory, and takes about 10 minutes
"""
import argparse
import heapq
import json
import pathlib
import urllib.request
import zipfile
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from multiprocessing import get_context

import polars as pl

URL = "https://www.kaggle.com/api/v1/datasets/download/Microsoft/microsoft-security-incident-prediction"
# Each column has one number that stands for "nothing"
WHO = {"DeviceId": 98799, "DeviceName": 153085, "AccountObjectId": 425863, "AccountSid": 441377, "AccountUpn": 673934, "AccountName": 453297}
WHAT = {"IpAddress": 360606, "Sha256": 138268, "FileName": 289573, "FolderPath": 117668, "Url": 160396, "ApplicationId": 2251, "OAuthApplicationId": 881, "ResourceIdName": 3586}
PARTS = 16                                      # so that it fits into the memory
SECOND_WEEK = datetime(2024, 6, 10)             # the first week is only there to learn
LATER = timedelta(days=1)                       # until then, nobody has decided yet

# What counts as the same, whether an attack switches it off, how many of the closed ones a person sees anyway, and how many of this kind may have been attacks
WAYS = {
    "The same kind of alert": ("kind", False, 0, None),
    "The same kind, computer and account": ("who", False, 0, None),
    "Exactly the same, with nothing new": ("all", False, 0, None),
    "... and one attack switches it off": ("all", True, 0, None),
    "... and a person still sees one of ten": ("all", True, 0.1, None),
    "... and at most 5% of this kind were attacks": ("all", True, 0.1, 0.05),
}


def prepare(folder):
    """One line for each alert of an incident: which rule raised it, who and what it is about, and what people said."""
    if not (folder / "guide.zip").exists():
        print("Downloading 538 MB", flush=True)
        urllib.request.urlretrieve(URL, folder / "guide.zip")
    columns = {name: (pl.col(name).filter(pl.col(name) != nothing).unique() + (number + 1) * 1_000_000).alias(name) for number, (name, nothing) in enumerate((WHO | WHAT).items())}
    rows = []
    for name in ("GUIDE_Train", "GUIDE_Test"):
        with zipfile.ZipFile(folder / "guide.zip") as file:
            file.extract(f"{name}.csv", folder)
        needed = ["OrgId", "IncidentId", "AlertId", "Timestamp", "DetectorId", "IncidentGrade", *WHO, *WHAT]
        pl.scan_csv(folder / f"{name}.csv", infer_schema_length=10000).select(needed).filter(pl.col("IncidentGrade").is_not_null()).with_columns(pl.col("Timestamp").str.slice(0, 19).str.to_datetime("%Y-%m-%dT%H:%M:%S")).sink_parquet(folder / f"{name}.parquet")
        (folder / f"{name}.csv").unlink()
        rows.append(folder / f"{name}.parquet")
    for part in range(PARTS):
        some = pl.scan_parquet(rows).filter(pl.col("OrgId") % PARTS == part).collect(engine="streaming")
        one = some.group_by("OrgId", "IncidentId", "AlertId").agg(pl.col("Timestamp").min().alias("time"), pl.col("DetectorId", "IncidentGrade").first(), *columns.values())
        one.select("OrgId", "IncidentId", "time", "DetectorId", "IncidentGrade", pl.concat_list(*WHO).alias("who"), pl.concat_list(*WHAT).alias("what")).write_parquet(folder / f"alerts-{part}.parquet")
    for file in rows:
        file.unlink()


class Harmless:
    """What was harmless before, for one kind of alert. New things are the same if they were all in one of the earlier alerts."""

    def __init__(self):
        self.alerts, self.with_this = {}, defaultdict(set)

    def add(self, things):
        if things not in self.alerts:
            self.alerts[things] = len(self.alerts)
            for thing in things:
                self.with_this[thing].add(self.alerts[things])

    def __contains__(self, things):
        alerts = sorted((self.with_this.get(thing, set()) for thing in things), key=len)
        return bool(alerts) and bool(set.intersection(*alerts))


def play(company, incidents, same, switch_off, sample, most):
    """Two weeks in one company. Returns how many incidents of the second week were closed, and how many of these nobody has seen."""
    def things(who, what):
        return {"kind": frozenset({0}), "who": who, "all": who | what}[same]
    harmless, attacks, decisions = defaultdict(Harmless), defaultdict(set), defaultdict(Counter)
    waiting, counted = [], Counter()
    for number, (time, last, attack, alerts) in enumerate(incidents):
        while waiting and waiting[0][0] <= time:
            _, _, was_attack, theirs = incidents[heapq.heappop(waiting)[1]]
            decisions_of = {rule for rule, _, _ in theirs}
            for rule in decisions_of:
                decisions[rule][was_attack] += 1
            for rule, who, what in theirs:
                if was_attack:
                    attacks[rule] |= who or what
                elif things(who, what):
                    harmless[rule].add(things(who, what))
        closed = all(things(who, what) in harmless[rule] and not (switch_off and attacks[rule] & (who or what)) and (most is None or decisions[rule][True] <= most * decisions[rule].total()) for rule, who, what in alerts)
        seen = not closed or zlib.crc32(f"{company} {number}".encode()) % 1000 < sample * 1000
        if seen:                                            # nobody decides about an alert that they never see
            heapq.heappush(waiting, (last + LATER, number))
        if time >= SECOND_WEEK:
            counted.update({(attack, "all"): 1, (attack, "unseen"): not seen})
    return counted


def play_part(job):
    folder, part, way = job
    rows = pl.read_parquet(folder / f"alerts-{part}.parquet").group_by("OrgId", "IncidentId").agg(pl.col("time").min(), pl.col("time").max().alias("last"), pl.col("IncidentGrade").first(), pl.struct("DetectorId", "who", "what").alias("alerts")).sort("OrgId", "time", "IncidentId")
    counted = Counter()
    for (company,), some in rows.group_by("OrgId", maintain_order=True):
        incidents = [(time, last, grade == "TruePositive", {(one["DetectorId"], frozenset(one["who"]), frozenset(one["what"])) for one in alerts}) for time, last, grade, alerts in some.select("time", "last", "IncidentGrade", "alerts").iter_rows()]
        if len({attack for _, _, attack, _ in incidents}) == 2:         # who always says the same teaches nothing
            here = play(company, incidents, *WAYS[way])
            counted += here
            counted.update({"companies": 1, "companies with a mistake": here[True, "unseen"] > 0})
    return counted


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("guide"), help="the folder for the downloaded incidents")
    args = parser.parse_args()
    args.data.mkdir(parents=True, exist_ok=True)
    if not (args.data / f"alerts-{PARTS - 1}.parquet").exists():
        prepare(args.data)
    results = {}
    with get_context("spawn").Pool(2) as pool:             # polars has threads, and these don't survive a fork
        for way in WAYS:
            counted = sum(pool.imap_unordered(play_part, [(args.data, part, way) for part in range(PARTS)]), Counter())
            results[way] = {"companies": counted["companies"], "companies with a mistake": counted["companies with a mistake"], "harmless": counted[False, "all"], "harmless closed": counted[False, "unseen"], "attacks": counted[True, "all"], "attacks closed": counted[True, "unseen"]}
            print(f"{way}: {counted[False, 'unseen'] / counted[False, 'all']:.1%} of the harmless incidents closed, and {counted[True, 'unseen'] / counted[True, 'all']:.2%} of the attacks", flush=True)
    pathlib.Path("results/real-companies.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
