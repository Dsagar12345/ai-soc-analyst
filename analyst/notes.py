"""Reads the note of a person who has found out that an alert is harmless: when will the same be harmless again?

The AI only sorts the note. Code finds the days and times in it, and notices when the two don't fit together.
Either way, the person sees what the program has understood before anything is closed.
"""
import re
from calendar import day_name, month_name, monthrange
from datetime import date, timedelta

from . import model
from .explain import quoted
from .learned import AGAIN, YEAR

KINDS = {"once": "a single event that is over, like a mistake or a repair. Example: I pulled the wrong plug.",
         "ends": "it goes on for some time, and the note says when it ends. Example: The students are here until 3 May.",
         "goes on": "it happens regularly or all the time, and the note names no end. Example: The heating does that every hour.",
         "if": "it is only all right if something else is true, and somebody has to look whether it is. Example: Fine if the door is locked.",
         "nothing": "the note does not say when or how often. Example: No problem."}
READER = """Something happened in a company's network. A person has found out why, and wrote a short note. You read the note and sort it by one question: does it say when, how often or for how long this happens? First copy the words that say it, or write "nothing". Then choose one of these:
""" + "\n".join(f"- {name}: {about}" for name, about in KINDS.items())
FORM = {"type": "object", "required": ["words", "kind"], "properties": {
    "words": {"type": "string", "maxLength": 100, "description": "The words of the note that say when, how often or for how long, or: nothing"},
    "kind": {"type": "string", "enum": list(KINDS)}}}

DAYS, MONTHS = [name.lower() for name in day_name], [name.lower() for name in month_name]
NUMBERS = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "couple": 2, "few": 3}
MONTH = "|".join(MONTHS[1:])
DAY = "|".join(DAYS)
COUNT = rf"(\d+|{'|'.join(NUMBERS)})"
CLOCK = r"(?<![\d.:])(\d{1,2})(?::(\d\d))?\s*(o'clock|a\.?m\b\.?|p\.?m\b\.?|in the (?:morning|afternoon|evening)|at night)?"
END = r"(?![\w:]|\.\d)"             # 10 is a time, but not in 10.10.10.42
# Words that limit something. If the AI hasn't seen a limit, but one of these is in the note, a person has to check it
LIMITS = r"\b(until|till|by|over|done|finish\w*|ends?|ended|stops?|last|only|just|once(?! (?:a|an|every|per)\b)|as long as|while|if|when|whenever|unless|except|without|not|never|but|off|this (?:week|month|weekend)|today|tonight|tomorrow)\b"

# Words that say that it is over. A note like "My mistake, it's corrected" names no time, but it isn't a reason for the next time either
OVER = r"\b(correct(?:ed|ion)|fix(?:ed)?|repaired|removed|replaced|deleted|solved|mistakes?|mistaken(?:ly)?|errors?|accident(?:s|ally)?|wrong|sorry|no longer|again,? (?:won't|will not))\b"
RARELY = rf"\b(month\w*|quarter\w*|year\w*|every other|every second|{MONTH})\b"          # not on every day, and code can't say on which
PART_OF_THE_DAY = r"\b(nights?|nightly|overnight|mornings?|afternoons?|evenings?|lunch\w*|daytime|by day|(?:office|working|business) hours)\b"
ENGLISH = set("a about again all always an and are as at be by day do does every for from has have he her his i in is it its keep my new no not of off ok on our she so that the their them they this to was we what when which will with yes you your".split())


def understand(note, today, chat=model.chat, **options):
    """When the same will be harmless again, as far as the note says. "unsure" says why a person should look closely."""
    answer = model.fields(chat([{"role": "system", "content": READER}, {"role": "user", "content": f"The note, from {today:%A, %d %B}:\n{note}"}], form=FORM, **options)) or {}
    return put_together(note, today, str(answer.get("kind")), str(answer.get("words")))


def put_together(note, today, kind, words="nothing"):
    """What the AI has said, together with the days and times that code has found."""
    found = {"kind": kind, "words": words if quoted(words, note) else "", "close": kind in ("ends", "goes on", "nothing"), "until": today + AGAIN, "weekdays": [], "hours": [], "unsure": ""}
    if kind not in KINDS:
        return found | {"unsure": "the AI gave no answer"}
    if not found["close"]:
        return found
    hours, rest = clocks(note)
    ends = last_day(rest, today)
    if kind == "ends" and not limited(rest) and not last_day(re.sub(DAY, " ", rest, flags=re.I), today):
        kind = "goes on"                    # "on Saturdays" is no end, and "every Thursday" isn't either
    doubts = []
    if kind == "ends":
        if not ends:
            doubts.append("the note names an end, but not the day")
        found["until"] = ends or today
    else:
        found["weekdays"], clear = weekdays(rest)
        if not clear or limited(rest) or last_day(re.sub(DAY, " ", rest, flags=re.I), today) or re.search(RARELY, rest, re.I) or (not found["weekdays"] and re.search(r"\bweek(ly)?\b", rest, re.I)):
            doubts.append("the note could have a limit that the program hasn't understood")
    if kind == "nothing" and re.search(OVER, note, re.I):
        doubts.append("the note sounds as if that was the last time")
    if not hours and re.search(PART_OF_THE_DAY, re.sub(r"\b(this (morning|afternoon|evening)|day and night|night and day)\b", " ", note, flags=re.I), re.I):
        doubts.append("the note names a part of the day, but not when it begins and ends")
    if re.search(r"\d", leftover(rest)):
        doubts.append("there is a number in the note that the program hasn't understood")
    if words.lower().strip(". ") not in ("", "nothing") and not found["words"]:
        doubts.append("the AI has quoted something that the note doesn't say")
    said = set(re.findall(r"[a-z]+", note.lower()))
    if len(said) > 3 and not said & ENGLISH:
        doubts.append("the program only understands notes in English")
    return found | {"hours": hours, "unsure": doubts[0] if doubts else "", "close": not doubts, "until": min(max(found["until"], today), today + YEAR)}


def limited(text):
    """Whether the note could limit something, apart from the days and times that code has found already."""
    return re.search(LIMITS, text, re.I) is not None


def last_day(text, today):
    """The last day that a note speaks of: until Friday, for two weeks, until the end of March. None if there is none."""
    text, found = text.lower(), []
    if re.search(r"\b(today|tonight|this (morning|afternoon|evening))\b", text):
        found.append(today)
    if re.search(r"\btomorrow\b", text):
        found.append(today + timedelta(1))
    found += [today + timedelta((DAYS.index(name) - today.weekday()) % 7) for name in re.findall(rf"\b({DAY})\b", text)]
    sunday = today + timedelta(6 - today.weekday())
    if re.search(r"\b(this week|weekend|end of (the|this) week)\b", text):
        found.append(sunday)
    if re.search(r"\bnext week\b", text):
        found.append(sunday + timedelta(7))
    if re.search(r"\b(this month|end of (the|this) month)\b", text):
        found.append(end_of_month(today.year, today.month))
    if re.search(r"\bend of (the|this) year\b", text):
        found.append(date(today.year, 12, 31))
    for end, before, name, after in re.findall(rf"(end of )?(?:(\d{{1,2}})(?:st|nd|rd|th|\.)? (?:of )?)?\b({MONTH})\b(?: (\d{{1,2}})(?:st|nd|rd|th)?\b(?!:))?", text):
        month, day = MONTHS.index(name), int(before or after or 0)
        year = today.year + (month < today.month)          # if the day is over already, it must be a mistake
        if 1 <= day <= monthrange(year, month)[1]:
            found.append(date(year, month, day))
        elif not day:
            found.append(end_of_month(year, month) if end else date(year, month, 1) - timedelta(1))      # "until March" can mean its first day
    for count, more, unit in re.findall(rf"\b(?:(?:for|in|takes?|needs?|lasts?|within)(?: the)?(?: next| about| another)? {COUNT}|{COUNT} more) (day|week|month)s?\b", text):         # but not "once a week"
        count = count or more
        found.append(today + timedelta((int(count) if count.isdigit() else NUMBERS[count]) * {"day": 1, "week": 7, "month": 30}[unit]))
    found = [day for day in found if day >= today]
    return max(found) if found else None


def end_of_month(year, month):
    return date(year, month, monthrange(year, month)[1])


def weekdays(text):
    """The days of the week that a note names, and whether that is clear. "Not on Sundays" isn't."""
    text, found = text.lower(), set()
    for first, last in re.findall(rf"\b({DAY})s? (?:to|until|till|through|-) ({DAY})s?\b", text):
        begin, end = DAYS.index(first), DAYS.index(last)
        found |= {(begin + n) % 7 for n in range((end - begin) % 7 + 1)}
    found |= {DAYS.index(name) for name in re.findall(rf"\b({DAY})s?\b", text)}
    if re.search(r"\b(week|working )days?\b", text):
        found |= set(range(5))
    if re.search(r"\bweekends?\b", text):
        found |= {5, 6}
    clear = not (found and re.search(r"\b(not|no|off|except|but|without|never|first|second|third|last|other|of (?:the|a|every|each) (?:month|quarter|year))\b", text))
    return [day_name[day] for day in sorted(found)], clear


def clocks(text):
    """The times in a note as [["02:00", "04:00"]], and the note without them. A single time is there twice."""
    found = []

    def clock(match):
        hour, minute, half = int(match[0]), int(match[1] or 0), (match[2] or "").replace(".", "")
        if half in ("pm", "in the afternoon", "in the evening") and hour < 12:
            hour += 12
        if half in ("am", "in the morning", "at night") and hour == 12:
            hour = 0
        return f"{hour % 24:02}:{minute:02}" if hour <= 24 and minute < 60 else None

    def two(match):
        first, last = match.groups()[:3], match.groups()[3:]
        first, last = clock(first if first[2] or not (last[2] or "").replace(".", "").endswith("m") else (*first[:2], last[2])), clock(last)      # from 2 to 4 pm
        if not (first and last):
            return match[0]
        found.append([first, last])
        return " "

    def one(match):
        said, sure = clock(match.groups()[1:]), match[1] or match[3] or match[4]
        if not (said and sure):
            return match[0]
        found.append([said, said])
        return " "

    text = re.sub(r"\bnoon\b", "12:00", re.sub(r"\bmidnight\b", "00:00", text, flags=re.I), flags=re.I)
    text = re.sub(rf"\b(?:between |from |at )?{CLOCK}(?: and is| and are| and)? ?(?:to|until|till|done by|finished by|finished at|-|–) ?{CLOCK}{END}", two, text, flags=re.I)
    text = re.sub(rf"\bbetween {CLOCK} and {CLOCK}{END}", two, text, flags=re.I)
    text = re.sub(rf"\b(at |around |about |by )?{CLOCK}{END}", one, text, flags=re.I)
    return found, text


def leftover(text):
    """The note without the numbers that aren't about time: computers, addresses, dates and how many days."""
    text = re.sub(r"\b(?=[\w.-]*[A-Za-z])(?=[\w.-]*\d)[\w.-]+|\b\d+(?:\.\d+){2,3}\b", " ", text)
    text = re.sub(rf"\b\d{{1,2}}(?:st|nd|rd|th|\.)? (?:of )?(?:{MONTH})\b|\b(?:{MONTH}) \d{{1,2}}\b", " ", text, flags=re.I)
    return re.sub(rf"\b{COUNT}\b(?: more| other)? (?:day|week|month|second|minute|hour)s?\b", " ", text, flags=re.I)
