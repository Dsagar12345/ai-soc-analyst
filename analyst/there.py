"""Can the weakness be on this server at all?

Every server on the internet is attacked all day with weaknesses that it doesn't have. The company has written down
what runs on it, the server says which programs it is, and the official records say which versions have the weakness.

The AI has one task here: it reads the note about the server once, and copies two things out of it. Which programs are
there, and does the note say that there is nothing else? Everything after that is code. Asked directly, a small AI said
that Log4Shell can't be on a server with Jira, because the note doesn't mention Log4j. But Jira is written in Java, and
Log4j is a part of many Java programs. Such things are written down in knowledge/programs.json, where people can check them.
"""
import re
from functools import cached_property

from . import model
from .explain import WARNING, quoted
from .knowledge import COMMON, has, mentioned
from .network import ours

READER = """You read what a company has written down about one of its servers, and fill in a form about it. Use only what the text says. Do not guess."""
QUESTION = """The text says “{words}”. What does that speak about: the programs on this server, or something else, like who uses it, what has changed or what is known?"""
FORM = {"type": "object", "required": ["it_speaks_about", "no_other_programs", "what_the_server_is_for", "programs"], "properties": {
    "it_speaks_about": {"type": "string", "maxLength": 60, "description": "The answer, in at most ten words"},
    "no_other_programs": {"type": "boolean", "description": "Whether these words say that no other programs run on this server"},
    "what_the_server_is_for": {"type": "string", "maxLength": 100, "description": "In the words of the text. Empty if it doesn't say"},
    "programs": {"type": "array", "items": {"type": "string", "maxLength": 100}, "description": "Everything that runs on this server: programs, services, tools and scripts, also small things that somebody made only for this company. In the words of the text"}}}

LANGUAGES = {"java": "Java", "php": "PHP", ".net": ".NET", "python": "Python", "javascript": "JavaScript", "ruby": "Ruby", "perl": "Perl", "erlang": "Erlang"}
SPOKEN = {"java": r"java(?!\s*script)|spring", "php": "php|laravel|symfony", ".net": r"\.net|asp|c#", "python": "python|django|flask", "javascript": r"javascript|typescript|node(?:\.?js)?|next\.?js|react|vue|angular", "ruby": "ruby|rails", "perl": "perl", "erlang": "erlang|elixir"}
LINUX, WINDOWS = r"\b(?:linux|debian|ubuntu|red ?hat|rhel|centos|alma|rocky|alpine|suse|fedora)\b", r"\bwindows\b"
BRINGS = {"debian 11": "Bash 5.1, OpenSSL 1.1.1", "debian 12": "Bash 5.2, OpenSSL 3.0", "debian 13": "Bash 5.2, OpenSSL 3.5", "ubuntu 22.04": "Bash 5.1, OpenSSL 3.0", "ubuntu 24.04": "Bash 5.2, OpenSSL 3.0", "ubuntu 26.04": "Bash 5.3, OpenSSL 3.5"}

NAME = r"(\.?[a-z](?:[\w.+#-]*[\w+#])?)"
DENIED = rf"\b(?:no|without|nor|neither)\s+(?:any\s+)?{NAME}(?!\s+v?\d)(?:\s+(?:or|nor)\s+{NAME})?"
GONE = r"\b(?:was|were|had|used to|formerly|removed|uninstalled|deleted|gone|replaced)\b"          # "MediaWiki was on it too"
WRITTEN = r"\b(?:written|wrote|programmed|built|developed|made)\b[^.]*"
ENOUGH = r"\b(?:nothing|without anything) (?:else|more|other)\b(?=\s*(?:[.,;:)]|$|(?:but|except|on|in|there|here|behind|besides|installed|running)\b|(?:runs?|is|stands)\s+(?:there|here|on|in|installed|running|behind)\b|runs?\s*[.,;:]))|\bno other (?:programs?|software|services?|tools?|applications?)\b|\b(?:only|just) (?:that|this)\b(?! \w)|\bthat(?:'?s| is) (?:all|it)\b(?! \w)"
SOFTWARE = r"[^.,;:]*\b(?:own|app|apps|application|program|tool|tools|script|scripts|service|interface|robot|bot|agent|converter|module|written|wrote|made|built|developed|programmed)\b[^.,;:]*"
# What a web server, a proxy or a database can do alone. If a text speaks of other work, somebody has forgotten to write down a program
THEIR_WORK = r"\b(?:time|proxy|gateway|balancer|web ?sites?|sites?|pages?|pictures?|photos?|images?|files?|downloads?|databases?|monitoring|metrics|mails?|name server|dns|backups?|vpn|cache|traffic|pass(?:es)?|delivers?)\b"
LITTLE = r"\b(?:here|there|only|just|runs?|with|that|this|from|also|server|computer|machine|version|it|is|on|and)\b"
ADDED = {"plugin", "plugins", "extension", "extensions", "add-on", "add-ons", "addons", "module", "modules"}
ORDINARY = {"exchange", "bind", "ghost", "squid", "envoy", "nexus", "bamboo", "jetty"}          # these names are also English words
GENERAL = COMMON | set("""multiple products product devices device edition editions community enterprise data center cloud service services manager control security gateway network online open source suite interface ui user
    command line cli access remote support systems portal client studio page builder content editor forms file files full cache public on in an or by with labs one free""".split())
MAKERS = set("apache microsoft oracle ibm adobe atlassian cisco vmware broadcom google apple sap citrix fortinet red hat hewlett packard progress zoho trend micro gnu elastic dell meta".split())


class Note:
    """What a company has written down about a server, as far as code and the AI can understand it."""

    def __init__(self, text, knowledge, names=(), ask=None):
        said = [word.lower() for found in re.findall(DENIED, text, re.I) for word in found if word]
        self.text, self.computers, self.ask = text, names, ask
        self.named = re.sub(DENIED, " ", text, flags=re.I)                      # without the things that are not there
        self.denied = {word for word in said if not whole(word, self.named)}
        linux, windows = (bool(re.search(pattern, text, re.I)) for pattern in (LINUX, WINDOWS))
        self.system = "Linux" if linux and not windows else "Windows" if windows and not linux else ""
        self.brings = next((parts for system, parts in BRINGS.items() if re.search(rf"\b{re.escape(system)}\b", text, re.I)), "")
        present = " ".join(part for part in re.split(r"(?<=[.;,])\s|\bbut\b", self.named) if not re.search(GONE, part, re.I))
        found = [name for name in knowledge.servers if self.names(name, present)]          # the programs that we know, each with its languages
        self.programs = {name: set(knowledge.servers[name]) for name in [*found, *(other for name in found for other in knowledge.brings.get(name, []))]}

    @cached_property
    def answer(self):
        """Does the text say that this is all? Only then it matters what else could be there, so only then the AI is asked."""
        only = (rf"\b(?:only|just)\s+(?:the\s+)?{re.escape(name)}\b|\b{re.escape(name)}\s+only\b" for name in self.programs)
        said = re.search("|".join([ENOUGH, *only]), self.text, re.I)
        return {"words": said[0]} | self.ask(said[0]) if said and self.ask else {}

    @property
    def nothing_else(self):
        return self.answer["words"] if self.answer.get("no_other_programs") is True else ""

    @cached_property
    def own(self):
        """What is there besides the programs that we know, with the languages that it could be written in. None means that nobody knows."""
        spoken = languages_in(self.named) - set().union(*self.programs.values())           # a language that none of them has must belong to something else
        listed = [part.strip() for words in self.answer.get("programs") or [] if quoted(words, self.text) for part in re.split(r"[,;&/]|\b(?:and|with|on|in)\b", words)]
        unknown = [part for part in listed if re.search(r"[a-z]{2}", part, re.I) and not self.knows(part)]

        # Code looks too, because the AI overlooks things: words like "tool", names that nobody knows, and work that needs a program
        rest = re.sub(ENOUGH, " ", self.named, flags=re.I)
        for name in sorted(self.programs, key=len, reverse=True):
            rest = re.sub(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", " ", rest, flags=re.I)
        if not unknown and (found := re.search(SOFTWARE, rest, re.I)):
            unknown.append(" ".join(found[0].split()))
        for word in re.findall(r"(?<![.!?]\s)(?<!^)\b[A-Z][\w+#-]{2,}(?:\.\w+)*", self.named):
            if word.lower().rstrip("s") not in self.computers | GENERAL and not self.knows(word) and not any(whole(word, part) for part in unknown):
                unknown.append(word)
        only_servers = all(languages <= {"other"} for languages in self.programs.values())
        if not (unknown or spoken) and only_servers and re.search(r"[a-z]{4}", re.sub(LITTLE, " ", rest, flags=re.I), re.I) and not re.search(THEIR_WORK, rest, re.I):
            unknown.append("a program that the text doesn't name")
        made = set().union(*(languages_in(sentence) for sentence in re.findall(WRITTEN, self.named, re.I)))         # if somebody made it, the text may say in which language
        return {f"something in {LANGUAGES[language]}": {language} for language in spoken} | dict.fromkeys(unknown, made if len(unknown) == 1 and made else None)

    def names(self, name, text=None):
        """Whether the text names this program. "The exchange of drawings" doesn't name Microsoft Exchange."""
        return whole(name, self.named if text is None else text, exactly=name.lower() in ORDINARY)

    def knows(self, words):
        return bool(any(self.names(name, words) or whole(words, name) for name in self.programs) or languages_in(words) or re.search(f"{LINUX}|{WINDOWS}", words, re.I))

    def speaks_of(self, words, relatives=()):
        """The word in the text that could mean this program, also under the name of a relative."""
        words, there = [*words, *(name for family in relatives if any(whole(word, name) for word in words for name in family) for name in family)], " ".join([self.named, *self.programs])
        return next((word for word in words if whole(word, there)), None)

    def could_have(self, kind, language, missing=()):
        """Something on this server that could be this program, or could have this part, or could call this tool."""
        if kind == "part" and (name := next((name for name, languages in self.programs.items() if language in languages and not (name in missing and self.denied & ADDED)), None)):
            return name
        if kind == "tool" and (name := next((name for name, languages in self.programs.items() if languages), None)):
            return name
        return next((words for words, languages in self.own.items() if languages is None or kind == "tool" or language in languages), None if self.programs or self.own else "a program that the text doesn't name")


def languages_in(text):
    return {language for language, pattern in SPOKEN.items() if re.search(rf"(?<![\w.])(?:{pattern})(?!\w)", text, re.I)}


def whole(word, text, exactly=False):
    return re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text, 0 if exactly else re.I) is not None


def distinctive(name, maker=""):
    """The words that only this program has in its name: Atlassian Jira Server and Data Center -> jira"""
    words = [word for word in re.findall(r"[a-z0-9]+", name.lower().replace("_", " ")) if len(word) > 1 and not word.isdigit() and word not in GENERAL]
    words += [word[:-1] for word in words if re.fullmatch(r"\w{2,}[a-z]\d", word)]          # Log4j2 is also Log4j
    return [word for word in words if word not in MAKERS and word not in maker.lower().split()] or words


def understand(text, company, knowledge, warn=True, chat=model.chat, **options):
    """Reads a note, with the help of the AI. If the AI gives no answer, nothing is ruled out."""
    def ask(words):
        messages = [{"role": "system", "content": READER + (WARNING if warn else "")}, {"role": "user", "content": f"The text:\n{text}\n\n{QUESTION.format(words=words)}"}]
        return model.fields(chat(messages, form=FORM, **options)) or {}
    return Note(text, knowledge, company.words, ask)


def reason(alert, company, knowledge):
    """The note about the attacked server as a reason to close the alert, with the problems that code can see."""
    target = alert["targets"][0]
    name, about = company.computers.get(target, (target, "Nobody has written down what runs there."))
    source = company.computers.get(alert["src"], (alert["src"],))[0]
    problems = ["the attack worked, so something is there"] if alert["worked"] else []
    if target not in company.computers:
        problems.append("nobody has written down what runs on it")
    elif name not in company.machines:
        problems.append("people work on it, so nobody knows everything that runs on it")
    if ours(alert["src"]):
        problems.append(f"the attack comes from {source}, which is inside, so somebody controls that computer")
    problems += [f"nobody has given “{title}” a number, so nobody can look it up" for title in alert["unnumbered"][:3]]
    for program in alert["programs"]:
        if target in company.computers and not whole(program.split("/")[0], about) and program.lower() != "unix":
            problems.append(f"the server says that it is {program}, but the text doesn't know that")
    facts = {number: knowledge.weakness(number) for number in alert["weaknesses"]}
    problems += [f"nobody knows what {number} is" for number, fact in facts.items() if not fact][:3]
    there = {number: found for number, fact in facts.items() if fact and (found := by_version(fact, about, alert["programs"]))[0]}
    problems += [f"{name} has {number}: {found[1]}" for number, found in list(there.items())[:5]]
    return {"source": name, "how": "not there", "text": f"{name}, {target}: {about}", "problems": problems, "there": list(there)}


def covers(reason, alert, company, knowledge, **options):
    """For each weakness: whether it can't be on the server, and why."""
    about, said = company.computers[alert["targets"][0]][1], {}

    def note():
        if about not in company.understood:                    # a note says the same every time, so the AI reads it once
            company.understood[about] = understand(about, company, knowledge, **options)
        return company.understood[about]
    for number in alert["weaknesses"]:
        fact = knowledge.weakness(number)
        out, why = decide(fact, about, alert["programs"], note, knowledge)
        said[f"{number}, {fact['name']}"] = {"quote": "", "because": why, "covered": out is False}
    return said


def decide(fact, about, programs, note, knowledge):
    """False if the weakness can't be there, True if it is there, None if nobody can tell. The AI is only asked if the versions don't say it."""
    found = by_version(fact, about, programs)
    return judge(fact, note(), knowledge) if found[0] is None else found


def by_version(fact, about, programs):
    """Whether the server has this weakness, as far as the versions can tell, and why. (None, "") if they can't."""
    said = ", ".join(program.replace("/", " ") for program in programs)
    for one in fact["programs"]:
        systems = one.get("systems", [])
        if systems and all("windows" in system.lower() for system in systems) and re.search(LINUX, f"{about} {said}", re.I) and not re.search(WINDOWS, about, re.I):
            return False, f"only {one['name']} on Windows has it, and this is Linux"
    answers = {words: has(fact, words) for words in (about, said) if words}
    for words, answer in answers.items():
        if answer:
            return True, f"{exact(fact, words, True)}, and {listed(fact)}"
    for words, answer in answers.items():
        if answer is False:
            return False, f"{exact(fact, words)}, and only {listed(fact)}"
    return None, ""


def exact(fact, words, only=False):
    """it runs WordPress 7.0.1. Or only the versions that have the weakness, if a server runs several"""
    found = [(one, version) for one in fact["programs"] for version in mentioned(one, words) if version]
    return " and ".join(dict.fromkeys(f"it runs {one['name']} {version}" for one, version in found if not only or has({"programs": [one]}, f"{one['name']} {version}")))


def listed(fact):
    """the versions 6.9.0 to before 6.9.5 and 7.0.0 to before 7.0.2 have the weakness"""
    ranges = list(dict.fromkeys(text for one in fact["programs"] for text in one.get("have_it", [])))[:6]
    if not ranges:
        return "some versions have the weakness"
    if len(ranges) == 1 and " " not in ranges[0]:
        return f"version {ranges[0]} has the weakness"
    return f"the versions {', '.join(ranges[:-1])}{' and ' if ranges[1:] else ''}{ranges[-1]} have the weakness"


def judge(fact, note, knowledge):
    """False if the weakness can't be on this server, None if it could be, and why."""
    product, what = fact["product"] or fact["name"], knowledge.programs.get(fact["product"])
    if not what:
        return None, f"nobody has written down yet what kind of program {product} is"
    kind, language, host = what["kind"], what.get("in"), what.get("of")
    words = distinctive(product) + [word for one in fact["programs"] for word in distinctive(one["name"], one.get("maker", ""))]
    if language in note.denied:
        return False, f"{product} needs {LANGUAGES[language]}, and the text says that this isn't there"
    if any(word in note.denied for word in words):
        return False, f"the text says that {product} isn't there"
    if what.get("on") and note.system not in ("", what["on"]):
        return False, f"{product} belongs to {what['on']}, and this is {note.system}"
    if note.brings and (found := has(fact, note.brings)) is not None:
        return (None, f"{product} comes with the system, and {listed(fact)}") if found else (False, f"the system there brings {note.brings}, and only {listed(fact)}")
    if host and note.speaks_of([host], knowledge.relatives):
        return (False, f"the text says that {host} has no extensions there") if note.denied & ADDED else (None, f"the text doesn't say which extensions {host} has there")
    if word := note.speaks_of(words, knowledge.relatives):
        return None, f"the text speaks of {word}, and this could be {product}"
    if not note.nothing_else:
        return None, "the text doesn't say that nothing else runs there"
    if kind == "system":
        return None, f"{product} belongs to the system, and the text doesn't say which version it has"
    who = note.could_have(kind, language, [name for name, parts in knowledge.without.items() if product in parts])
    if kind == "part":
        return (None, f"{product} is a part of many programs that are written in {LANGUAGES[language]}, and {who} could have it") if who else (False, f"{product} is only a part of programs that are written in {LANGUAGES[language]}, and none of them is there")
    if kind == "tool":
        return (None, f"{who} could call {product}") if who else (False, f"nothing there could call {product}")
    return (None, f"nobody knows what {who} is, so it could be {product}") if who else (False, f"{product} isn't there, because the text names everything that runs on the server")
