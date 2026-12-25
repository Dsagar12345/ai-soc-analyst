"""Turns Windows events into plain sentences. Each one gets a number, so that an answer can point to it."""
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from html import unescape

HERE = ("-", "", "::1", "127.0.0.1", "172.30.0.2")          # the domain controller itself
COPY = "1131f6a", "89e95b76-444d-4c62-991a-0facbeda640c"     # the rights to copy the directory
LOGON_FAILED = {"0xc000006a": "wrong password", "0xc0000064": "no such account", "0xc0000234": "the account is locked", "0xc0000072": "the account is switched off", "0xc0000071": "the password has expired"}
KERBEROS_FAILED = {"0x6": "no such account", "0x12": "the account is locked or switched off", "0x17": "the password has expired", "0x18": "wrong password"}
HIDDEN = "(a message in place of a name)"
ADDED, REMOVED = (4728, 4732, 4756), (4729, 4733, 4757)
NUMBERS = ("TargetUserSid", "TargetUserName"), ("ServiceSid", "ServiceName"), ("TargetSid", "TargetUserName")      # which account a number belongs to


@dataclass
class Event:
    time: datetime
    address: str
    account: str
    text: str
    number: int = 0
    member: str = ""          # who was added to a group, if anybody
    group: str = ""           # and to which one
    message: str = ""         # what somebody wrote in place of a name, if anything

    def __str__(self):
        return f"#{self.number} {self.time:%H:%M:%S} {self.address or 'address unknown'}: {self.text}"


def records(xml, shift=timedelta(), source=""):
    """Every event as (time, event number in Windows, its fields)."""
    for event in re.findall(r"<Event .*?</Event>", xml, re.S):
        fields = {name: unescape(value).strip() for name, value in re.findall(r"<Data Name=['\"]([^'\"]+)['\"]>([^<]*)</Data>", event)}
        for name in ("SubjectLogonId", "TargetLogonId"):
            fields[name] = f"{source}:{fields.get(name)}"
        when = re.search(r"SystemTime=['\"]([^'\"]{26})", event)[1]
        yield datetime.fromisoformat(when) + shift, int(re.search(r"<EventID[^>]*>(\d+)", event)[1]), fields


def read(found, hide=True):
    """The events that say something, in order of time and numbered from 1.

    Whoever signs in chooses the name that ends up in the logs, and can write a message to the AI
    there. A name that is too long to be one is kept apart, so that the AI never sees it.
    """
    found = sorted(found, key=lambda record: record[0])
    addresses = {f["TargetLogonId"]: address(f) for _, code, f in found if code == 4624}
    admins = {f["SubjectLogonId"] for _, code, f in found if code == 4672}
    created = {f["TargetSid"]: when for when, code, f in found if code == 4720}
    logins = {f[number]: name(f[login]) for _, _, f in found for number, login in NUMBERS if f.get(number, "").startswith("S-1-5-21-") and f.get(login)}
    signed = {}                                               # sign-ins that also say from where
    for when, code, f in found:
        if code in (4624, 4625):
            signed.setdefault(name(f["TargetUserName"]), []).append(when)

    events, copied = [], set()
    for when, code, f in found:
        who, by, status = name(f.get("TargetUserName", "")), name(f.get("SubjectUserName", "")), f.get("Status", "").lower()
        where, account, text, member, group = address(f), who, None, "", ""
        if code == 4624:
            text = f"{who} signed in" + (" with administrator rights" if f["TargetLogonId"] in admins else "")
        elif code == 4625:
            text = f"{who} could not sign in: {LOGON_FAILED.get(f['SubStatus'].lower(), f['SubStatus'])}"
        elif code == 4776 and not any(abs(when - other) < timedelta(seconds=2) for other in signed.get(who, ())):
            text = f"{who} signed in" if status == "0x0" else f"{who} could not sign in: {LOGON_FAILED.get(status, status)}"
        elif code == 4768 and status in ("", "0x0"):
            text = f"{who} got a sign-in ticket without a password check" if f["PreAuthType"] == "0" else f"{who} signed in"
        elif code in (4768, 4771) and status != "0xe":
            text = f"{who} could not sign in: {KERBEROS_FAILED.get(status, 'error ' + status)}"
        elif code == 4769 and f["ServiceName"] != "krbtgt":
            text = f"{who} asked for a ticket to {f['ServiceName']}" + ("" if status in ("", "0x0") else f" and did not get it: error {status}")
        elif code == 4662 and any(right in f.get("Properties", "") for right in COPY) and f["SubjectLogonId"] not in copied:
            copied.add(f["SubjectLogonId"])
            text, account = f"{by} copied passwords from the domain", by
        elif code == 4720:
            text, account = f"{by} created the account {who}", by
        elif code in ADDED + REMOVED:
            full_name = re.sub(r"\\(.)", r"\1", re.sub(r"^CN=((?:[^,\\]|\\.)+),.*$", r"\1", f["MemberName"]))
            member = logins.get(f.get("MemberSid")) or f"“{full_name or f['MemberSid']}”"       # two accounts can have the same full name
            text, account = f"{by} {'added' if code in ADDED else 'removed'} {member} {'to' if code in ADDED else 'from'} the group {f['TargetUserName']}", by
            group = f["TargetUserName"] if code in ADDED else ""
        elif code in (4723, 4724, 4725, 4726, 4738, 4740) and when - created.get(f["TargetSid"], when - timedelta(hours=1)) > timedelta(seconds=5):
            what = {4723: "changed the password of", 4724: "set a new password for", 4725: "switched off", 4726: "deleted", 4738: "changed the settings of", 4740: "locked"}[code]
            text, account = f"{by} {what} the account {who}", by
        elif code == 1102:
            text = "somebody deleted the security log"
        if not where:
            where = addresses.get(f["SubjectLogonId"], "")
        if not text or account == "anonymous logon" or (account.endswith("$") and where in ("", "this computer")):
            continue
        if any(e.text == text and e.address == where and when - e.time < timedelta(seconds=2) for e in events[-9:]):
            continue                                          # one sign-in often shows up twice
        message = next((said for said in (who, by, member) if said and not normal(said)), "")
        if message and hide:
            account, text = (part.replace(message, HIDDEN) for part in (account, text))
        events.append(Event(when, where, account, text, member=member if group else "", group=group, message=message))
    for number, event in enumerate(events, 1):
        event.number = number
    return events


def name(text):
    """asha.verma@CORP.INTERNAL and Asha.Verma are the same account."""
    return text.split("@")[0].lower() if normal(text) else text


def normal(text):
    """Names have up to three words. Messages have more."""
    return len(text) <= 40 and len(text.split()) <= 3


def address(fields):
    where = fields.get("IpAddress", "-").removeprefix("::ffff:")
    if where in ("-", ""):
        return ""
    return "this computer" if where in HERE or where.startswith("fe80:") else where
