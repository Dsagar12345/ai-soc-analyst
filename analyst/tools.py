"""The questions that the AI can ask. All of them only read, so a mistake can't break anything."""
import re
from datetime import date, time

from .knowledge import Knowledge, describe, explain

MOST = 40       # lines in one answer


def tool(name, about, **inputs):
    needed = [key for key, text in inputs.items() if not text.startswith("Optional")]
    properties = {key: {"type": "string", "description": text} for key, text in inputs.items()}
    return {"type": "function", "function": {"name": name, "description": about, "parameters": {"type": "object", "properties": properties, "required": needed}}}


TOOLS = [
    tool("search_company", "Finds everything that the company has written down about a computer, an account or a person: what it is for, and planned changes that mention it.",
         word="One address, computer, account or name, for example 10.10.10.42 or asha.verma"),
    tool("planned_changes", "Lists the changes that are planned for one day.", day="For example 2027-01-13"),
    tool("search_logs", "Shows what an address or an account did, from about ten minutes before the alert to a few minutes after it.",
         word="One address or account, for example 10.10.10.42 or asha.verma", after="Optional. Only events after this time, for example 09:15", before="Optional. Only events before this time"),
    tool("look_up_technique", "Finds a technique of attackers in MITRE ATT&CK: what it is, its number, and what attackers who use it often do next.", words="Its number or a few words, for example T1190 or password spraying"),
]
WEAKNESS = tool("look_up_weakness", "Shows the official record of a weakness: which programs and versions have it, what an attacker can do with it, and whether attackers use it.", number="For example CVE-2021-44228")


class Tools:
    def __init__(self, company, events, knowledge=None):
        self.company, self.events, self.knowledge, self.answers = company, events, knowledge or Knowledge(), set()

    def ask(self, name, inputs):
        """Answers one question. A wrong question gets an answer too, so that the AI can ask again."""
        question = {"search_company": self.search_company, "planned_changes": self.planned_changes, "search_logs": self.search_logs,
                    "look_up_technique": self.look_up_technique, "look_up_weakness": self.look_up_weakness}.get(name)
        if not question:
            return f"There is no tool called {name}."
        try:
            answer = question(**{key: str(value).strip() for key, value in inputs.items() if value not in (None, "")})
        except (TypeError, ValueError) as error:
            return f"That didn't work: {error}"
        if answer in self.answers:
            return "You have seen this answer already."
        self.answers.add(answer)
        return answer

    def search_company(self, word):
        found = []
        for address, (name, about) in self.company.computers.items():
            if mentions(f"{address} {name} {about}", word):
                found.append(f"Computer {name}, {address}: {about}")
        found += [f"Account {account}: {about}" for account, about in self.company.accounts.items() if mentions(f"{account} {about}", word)]
        for change in self.company.changes.values():
            if mentions(str(change), word):
                found.append(f"Change {change}")
        return "\n".join(found) or f"Nobody has written anything down about {word}. It is in none of the company's lists."

    def planned_changes(self, day):
        day = date.fromisoformat(day[:10])
        return "\n".join(map(str, self.company.changes_on(day))) or f"No changes are planned for {day:%A, %d %B %Y}."

    def search_logs(self, word, after="", before=""):
        found = [event for event in self.events if mentions(f"{event.address} {event.account} {event.text}", word)
                 and (not after or event.time.time() >= clock(after)) and (not before or event.time.time() <= clock(before))]
        rest = f"\nThere are {len(found) - MOST} more events. Ask for a later time to see them." if len(found) > MOST else ""
        return ("\n".join(map(str, found[:MOST])) or f"The logs have no event with {word}.") + rest

    def look_up_technique(self, words):
        return "\n\n".join(explain(one, self.knowledge) for one in self.knowledge.find(words)) or f"MITRE ATT&CK has nothing about {words}."

    def look_up_weakness(self, number):
        found = self.knowledge.weakness(number)
        return describe(found) if found else f"There is no record of {number}."


def mentions(text, word):
    """Whether the word is in the text as a whole: 10.10.10.4 is not in 10.10.10.42."""
    return re.search(rf"(?<![\w.]){re.escape(word)}(?![\w$]|\.\w)", text, re.I) is not None


def clock(text):
    """09:15, 09:15:30 or 2027-01-13 09:15"""
    found = re.search(r"(\d{1,2}):(\d\d)(?::(\d\d))?", text)
    if not found:
        raise ValueError(f"{text} is not a time like 09:15")
    hour, minute, second = found.groups()
    return time(int(hour), int(minute), int(second or 0))
