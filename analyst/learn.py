"""Gets what the world knows about weaknesses and attackers, so that the AI can look it up instead of guessing.

    python -m analyst.learn

This writes two files into the folder "knowledge": every weakness that attackers are known to use, with the official
text and the versions that have it, and every technique in MITRE ATT&CK. Run it once a week. It needs about a minute.
"""
import json
import pathlib
import re
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from . import versions

FOLDER = pathlib.Path(__file__).parent.parent / "knowledge"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"         # CISA's list, from CISA itself
RECORD = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{thousand}xxx/{number}.json"      # the official record of a weakness
ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
LONGEST = 900                   # letters of a description
MANY = 40                       # versions or programs of one weakness
COMMON = {"server", "http", "https", "software", "foundation", "project", "core", "plugin", "platform", "web", "application", "framework", "for", "the", "and", "of", "inc", "group", "system", "management"}
OFTEN, ENOUGH = 0.3, 15         # what at least 30% of at least 15 groups do is worth looking for


def get(address):
    with urllib.request.urlopen(address, timeout=60) as answer:
        return json.load(answer)


def record(number):
    """The official record of a weakness, like CVE-2021-41773."""
    _, year, digits = number.split("-")
    return get(RECORD.format(year=year, thousand=digits[:-3], number=number))


def weakness(official, listed=None):
    """What the AI and the code need from a record and from CISA's list."""
    parts = [official["containers"]["cna"], *official["containers"].get("adp", [])]
    english = [text["value"] for text in parts[0].get("descriptions", []) if text.get("lang", "en").lower().startswith("en")]
    programs = affected(parts[0]) or next((found for part in parts[1:] if (found := affected(part))), [])
    listed = listed or {}
    maker, name = listed.get("vendorProject", ""), listed.get("product", "")
    if not programs and name:
        programs = from_text(maker, name, " ".join(english))
    return {"number": official["cveMetadata"]["cveId"],
            "name": listed.get("vulnerabilityName") or parts[0].get("title") or short(" ".join(english), 80),
            "product": product(maker, name) or (product(programs[0].get("maker", ""), programs[0]["name"]) if programs else ""),
            "about": short(" ".join(english)),
            "programs": programs,
            "used_since": listed.get("dateAdded"), "ransomware": listed.get("knownRansomwareCampaignUse") == "Known"}


BOUND = r"(?:before|prior to|through|up to and including|up to)"
RANGE = rf"(?:\d[\d.]*\.x\s+)?{BOUND}\s+(?:version\s+)?{versions.NUMBER}(?![\w]|[._]\w)|{versions.NUMBER}\s+and\s+(?:earlier|prior|below)"
RANGES = re.compile(rf"(?:{RANGE})(?:\s*(?:,\s*and|,\s*or|,|and|or)\s+(?:{RANGE}))*", re.I)


def from_text(maker, name, text):
    """Old records have no list of versions, but their text often says it: "PHPUnit before 4.8.28 and 5.x before 5.6.3 allows ..."

    The program has to be named right before the versions, and nothing about versions may be left over.
    """
    makers, words = ([word for word in re.findall(r"[a-z0-9]+", part.lower()) if word not in COMMON and len(word) > 1] for part in (maker, name))
    for sentence in re.split(r"(?<=[a-z)\"])\.\s+(?=[A-Z])", text)[:2]:
        found = RANGES.search(sentence)
        if not found:
            continue
        front, after = sentence[:found.start()].lower(), sentence[found.end():]
        named = [(at.end(), word) for word in [*makers, *words] for at in re.finditer(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", front)]
        if not named or len(front) - max(named)[0] > 45 or re.search(rf"\b{BOUND}\b|\bearlier\b|\d\.[\dx]", after):
            return []
        reaches = [versions.understand(one.replace("version ", "")) for one in re.findall(RANGE, found[0], re.I)]
        if not all(reaches):
            return []
        called = list(dict.fromkeys(word for _, word in sorted(named) if word not in makers)) or makers
        return [{"name": " ".join(called), "maker": maker, "have_it": [versions.say(*reach) for one in reaches for reach in one]}]
    return []


def product(maker, name):
    """Apache Struts, and not Apache Apache Struts"""
    maker, name = " ".join(maker.split()), " ".join(name.split())
    return name if not maker or maker.lower() in name.lower() or maker.lower() in versions.UNKNOWN else f"{maker} {name}"


def affected(part):
    """The programs that have the weakness, and in which versions."""
    programs = {}
    for one in part.get("affected", []):
        maker, name = (str(one.get(key) or "").strip() for key in ("vendor", "product"))
        if name.lower() in versions.UNKNOWN or len(programs) >= MANY:
            continue
        program = programs.setdefault((maker, name), {"name": name, "maker": maker, "systems": [], "have_it": [], "do_not": [], "others": False, "unclear": False})
        program["systems"] = sorted({*program["systems"], *one.get("platforms", [])})[:MANY]
        program["others"] |= one.get("defaultStatus") == "affected"
        for entry in one.get("versions", []):
            found = versions.of(entry, lambda text, names=(name, maker): without(text, names))
            if found is None:
                program["unclear"] |= entry.get("status") == "affected"
                continue
            for status, reach in found:
                some = program["have_it" if status == "affected" else "do_not"]
                if len(some) >= MANY:
                    program["unclear"] = True
                elif status != "unknown" and (text := versions.say(*reach)) not in some:
                    some.append(text)
        program["unclear"] |= not (program["have_it"] or program["others"])
    return [{key: value for key, value in program.items() if value} for program in programs.values()]


def without(text, names):
    """"Apache HTTP Server 2.4.49" is only a version with the name in front of it."""
    for name in names:
        if text.lower().startswith(name.lower() + " "):
            return text[len(name):].strip()
    return text


def short(text, most=LONGEST):
    """The first sentences, as many as fit."""
    text = " ".join(text.split())
    if len(text) <= most:
        return text
    end = text.rfind(". ", 0, most)
    return text[:end + 1] if end > most // 3 else text[:most].rsplit(" ", 1)[0] + " ..."


def techniques(attack):
    """Every technique of MITRE ATT&CK, and what the groups that use it often do as well."""
    things = {thing["id"]: thing for thing in attack["objects"] if not thing.get("revoked") and not thing.get("x_mitre_deprecated")}
    tactics = {thing["x_mitre_shortname"]: thing["name"] for thing in things.values() if thing["type"] == "x-mitre-tactic"}
    numbers = {key: next(link["external_id"] for link in thing["external_references"] if link["source_name"] == "mitre-attack") for key, thing in things.items() if thing["type"] == "attack-pattern"}
    names = {numbers[key]: things[key]["name"] for key in numbers}
    users = defaultdict(set)
    for thing in things.values():
        source, target = thing.get("source_ref"), thing.get("target_ref")
        if thing["type"] == "relationship" and thing["relationship_type"] == "uses" and target in numbers and things.get(source, {}).get("type") in ("intrusion-set", "campaign"):
            users[numbers[target]].add(source)
    everybody = len(set().union(*users.values()))
    preparing = {numbers[key] for key in numbers if {phase["phase_name"] for phase in things[key]["kill_chain_phases"]} <= {"reconnaissance", "resource-development"}}

    def next_steps(number):
        """Often together, and more often than with other attackers. For example, half of those who attack a public server leave a web shell."""
        some, found = users[number], []
        for other, theirs in users.items():
            share, usual = len(some & theirs) / max(len(some), 1), len(theirs) / everybody
            if len(some) >= ENOUGH and share >= OFTEN and share > 1.2 * usual and other not in preparing and other.split(".")[0] != number.split(".")[0]:
                found.append((share * share / usual, other, round(share, 2)))
        return [[other, share] for _, other, share in sorted(found, reverse=True)[:6]]

    found = []
    for key, number in numbers.items():
        thing = things[key]
        parent = names.get(number.split(".")[0]) if "." in number else None
        about = re.sub(r"\(Citation: [^)]*\)|</?code>", "", re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", thing["description"]))
        found.append({"number": number, "name": f"{parent}: {thing['name']}" if parent else thing["name"], "about": short(about, 500),
                      "tactics": [tactics[phase["phase_name"]] for phase in thing["kill_chain_phases"] if phase["phase_name"] in tactics],
                      "groups": len(users[number]), "next": next_steps(number)})
    return sorted(found, key=lambda one: one["number"])


def write(name, about, rows):
    """One row per line, so that a change is easy to see."""
    lines = ",\n".join(json.dumps(row, ensure_ascii=False) for row in rows)
    (FOLDER / name).write_text(f'{{"about": {json.dumps(about, ensure_ascii=False)},\n"rows": [\n{lines}\n]}}\n', encoding="utf-8", newline="\n")


def main():
    FOLDER.mkdir(exist_ok=True)
    listed = get(KEV)
    with ThreadPoolExecutor(16) as many:
        rows = list(many.map(lambda one: weakness(record(one["cveID"]), one), listed["vulnerabilities"]))
    write("weaknesses.json", {"list": f"CISA's Known Exploited Vulnerabilities of {listed['catalogVersion'].replace('.', '-')}, public domain (CC0)",
                              "texts": "CVE® records, © The MITRE Corporation, reproduced with its permission: https://www.cve.org/legal/termsofuse"},
          sorted(rows, key=lambda row: [int(part) for part in row["number"].split("-")[1:]]))
    known = {row["name"] for row in json.loads((FOLDER / "programs.json").read_text(encoding="utf-8"))["rows"]}
    if new := sorted({row["product"] for row in rows} - known):
        print("Nobody has written down in programs.json yet what these are, so alerts about them always go to a person:\n  " + "\n  ".join(new))
    attack = get(ATTACK)
    version = next(thing["x_mitre_version"] for thing in attack["objects"] if thing["type"] == "x-mitre-collection")
    found = techniques(attack)
    write("techniques.json", {"list": f"MITRE ATT&CK® {version}",
                              "license": "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"}, found)
    print(f"{len(rows):,} weaknesses and {len(found):,} techniques.")


if __name__ == "__main__":
    main()
