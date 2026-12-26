"""Does a version have a weakness? Code compares the numbers, because an AI is bad at that.

A range is written as people would: "6.9.0 to before 6.9.5", "up to 2.3", "2.4.49", or "all".
"""
import re

EARLY = ("alpha", "beta", "rc", "cr", "m", "milestone", "preview", "pre", "dev", "snapshot", "nightly", "ea")      # these come before the real version
NUMBER = r"v?\d+(?:[.\d]*\d)?(?:[-+._ ]?(?:alpha|beta|rc|cr|m|milestone|preview|pre|dev|snapshot|p|patch|sp|ext|build|update|u|r|s|h|hotfix|hf)?[-._ ]?\d+)*[a-z]?"
WORDS = [(r"\bprior to\b|\bearlier than\b|\bless than\b|\bbefore\b|\bbelow\b|<(?!=)", "<"), (r"\bup to and including\b|\bup to\b|\bthrough\b|≤|<=", "<="),
         (r"\bfrom\b|\bsince\b|\bstarting with\b|≥|>=", ">="), (r"\bversions?\b|\breleases?\b|\ball\b|\bv(?=\d)", " ")]
UNKNOWN = ("", "n/a", "unspecified", "unknown", "-", "*", "0", "none")


def key(version):
    """Something that Python can compare: 2.0-beta9 < 2.0 = 2.0.0 < 2.0a < 2.0.1"""
    parts = [(1, int(part)) if part.isdigit() else (0, part) if part in EARLY else (1, 0.5, part) for part in re.findall(r"\d+|[a-z]+", version.lower()) if part != "v"]
    return (parts + [(1, 0)] * 12)[:12]


def after(version):
    """The first version that doesn't begin like this one: 2.4 -> 2.5"""
    *front, last = version.split(".")
    return ".".join([*front, str(int(re.match(r"\d+", last)[0]) + 1)])


def understand(text):
    """What somebody has written about versions, as a list of ranges. None if that isn't clear."""
    text = re.sub(r"(?<![\w.])(\d+(?:\.\d+)*) (?=\1\.\d)", "", f" {text.lower().strip()} ")       # Apache writes "2.4 2.4.49"
    for pattern, sign in WORDS:
        text = re.sub(pattern, f" {sign} ", text)
    text = re.sub(rf"({NUMBER})\s+(?:and|or) (?:earlier|prior|older|lower|below)\b", r"<= \1", text)
    text = re.sub(rf"({NUMBER})\s*(?:-|–|to)\s+({NUMBER})", r">= \1 <= \2", text)
    found = re.findall(rf"(<=|>=|<|>|=)?\s*({NUMBER}(?:\.x|\.\*)?)(?![\w.(])", text)
    if not found or re.sub(rf"(<=|>=|<|>|=)?\s*{NUMBER}(?:\.x|\.\*)?|[\s,;]", "", text):
        return None                                           # there are other words, and they may matter
    low = high = None
    for sign, version in found:
        version = version.removeprefix("v")
        if version.endswith((".x", ".*")):
            version = version[:-2]
            if not sign:
                low, high = version, "<" + after(version)
                continue
        if sign in (">=", ">"):
            low = version
        elif sign in ("<", "<="):
            high = sign + version
        elif len(found) == 1:
            return [(version, "<=" + version)]
        elif low is None and high is None:
            low = version                                     # "5.0.x before 5.0.23"
        else:
            return None
    return [(low or "0", high)] if low or high else None


def of(entry, clean=lambda text: text):
    """The ranges of one entry in an official record, each with its status, like [("affected", ("6.9.0", "<6.9.5"))]. None if that isn't clear."""
    first, before, last = (str(entry.get(name) or "").strip() for name in ("version", "lessThan", "lessThanOrEqual"))
    status, changes = entry.get("status", "affected"), entry.get("changes") or []
    if entry.get("versionType") == "git":
        return None
    low = "0" if first.lower() in UNKNOWN else re.sub(r"\.[x*]$", "", first, flags=re.I)
    if changes and re.fullmatch(NUMBER, low, re.I) and all(re.fullmatch(NUMBER, str(one["at"]), re.I) for one in changes):      # "affected since 2.0, not since 2.3.1, but again since 2.4"
        found = []
        for change in sorted(changes, key=lambda one: key(one["at"])):
            found.append((status, (low, "<" + change["at"])))
            low, status = change["at"], change["status"]
        end = high(before, last)
        return [*found, (status, (low, end))] if end or status == "unaffected" else None
    if before or last:
        end = high(before, last)
        if "*" in (before, last):
            return [(status, (low, None))] if low == "0" or re.fullmatch(NUMBER, low, re.I) else None
        return [(status, (low, end))] if end and (low == "0" or re.fullmatch(NUMBER, low, re.I)) else None
    found = understand(clean(first)) if first.lower() not in UNKNOWN else None
    return [(status, found[0])] if found else None


def high(before, last):
    """Where a range ends: "<7.0.2", or None if that isn't a version."""
    sign, end = ("<", before) if before and before != "*" else ("<=", last)
    if not re.fullmatch(rf"{NUMBER}(?:\.\*)?", end, re.I):
        return None
    return "<" + after(end[:-2]) if end.endswith(".*") else sign + end


def say(low, high):
    """2.4.49, up to 2.3, 6.9.0 to before 6.9.5"""
    if high is None:
        return "all" if low == "0" else f"{low} and later"
    before, end = ("before ", high[1:]) if not high.startswith("<=") else ("", high[2:])
    if low == end:
        return end
    return f"{before or 'up to '}{end}" if low == "0" else f"{low} to {before}{end}"


def hear(text):
    """The other way round."""
    if text == "all":
        return "0", None
    if text.endswith(" and later"):
        return text.removesuffix(" and later"), None
    low, to, end = text.partition(" to ")
    if text.startswith(("before ", "up to ")):
        low, end = "0", text.removeprefix("up to ")
    elif not to:
        return text, "<=" + text
    return low, "<" + end.removeprefix("before ") if end.startswith("before ") else "<=" + end


def inside(version, text):
    """Is this version in the range? None if the version isn't exact enough to tell: "2.4" could be 2.4.49 or not."""
    low, high = hear(text)
    exact = version.count(".") >= 2 or not re.fullmatch(r"v?[\d.]+", version)
    first, last = key(version), None if exact else key(after(version))                         # 2.4 can be anything before 2.5
    above = low == "0" or key(low) <= first
    below = high is None or (first <= key(high[2:]) if high.startswith("<=") else first < key(high[1:]))
    if last is None:
        return above and below
    end = None if high is None else key(high.lstrip("<="))
    if (end is not None and end < first) or (low != "0" and key(low) >= last) or (end == first and not high.startswith("<=")):
        return False
    return True if above and (end is None or end >= last) else None
