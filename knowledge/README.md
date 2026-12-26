# What the program knows

| File | What it is | Where it comes from |
| --- | --- | --- |
| [weaknesses.json](weaknesses.json) | 1,867 weaknesses in programs that attackers really use, and which versions have them | [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and the official [CVE records](https://github.com/CVEProject/cvelistV5) |
| [techniques.json](techniques.json) | 706 techniques of attackers, and what the groups that use one often do next | [MITRE ATT&CK](https://attack.mitre.org) 20.2 |
| [programs.json](programs.json) | What kind of thing each program is, and what it is written in | Written by hand |

To get the newest lists:

```
python -m analyst.learn
```

This downloads about 90 MB and takes less than a minute. If CISA's list has a new program, the command says so. Then somebody has to add a line to `programs.json`. Until then, alerts about this program always go to a person.

If an alert is about a weakness that isn't on CISA's list, the program downloads its official record once, into the folder `more`. Only the number leaves your computer.

## Which versions have it?

The official records say it in many ways: `before 5.6.3`, `7.2.x below 7.2.34`, `lessThan: 2.4.51`. [versions.py](../analyst/versions.py) understands all versions for 1,029 of the 1,867 weaknesses. For the others, some versions or all of them are unclear. Then the program doesn't guess, and a person decides.

## Why is one file written by hand?

A server with Jira can have a weakness in Log4j, even if nobody has written down that Log4j is there, because Jira is written in Java, and Log4j is a part of many Java programs. No official list says that. An AI knows it, but [it made dangerous mistakes when I relied on that](../docs/how-it-was-made.md#can-the-weakness-be-there-at-all). So `programs.json` says it in a way that everybody can check:

- **rows:** each of the 770 programs on CISA's list is a program, a part of other programs, a tool that others call, an extension, or it belongs to the operating system.
- **servers:** the languages of about 120 programs that often run on servers. For a program that isn't there, everything stays possible.

## Licences

CISA's list is in the public domain (CC0). The texts and versions are from CVE® records, © The MITRE Corporation, [used under these terms](https://www.cve.org/legal/termsofuse). MITRE ATT&CK® is © The MITRE Corporation, reproduced and distributed with the permission of The MITRE Corporation, [under these terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
