# The cases

[cases.json](cases.json) lists 43 alerts: 30 attacks, and 13 harmless alerts that look just like them. For each one it says when it happened, what the right answer is and why.

They come from my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab), a real Windows Server 2025 domain with the attacks and the Splunk rules that catch them. [record.py](record/record.py) acts out every case from a computer with its own address:

- The attacks use Kali's tools: NetExec for password spraying, Impacket for the others.
- The harmless ones do the same kind of thing for a good reason. A vulnerability scanner asks for every ticket. A second domain controller copies all passwords. People mistype their new password. The domain controller really restarts while seven people try to sign in.
- All accounts and passwords are made up, and only ever worked in this domain.
- An ordinary morning is part of every case: 18 people sign in and open files and programs, while the paper scanner, the monitoring and the copy for Microsoft 365 do their rounds.

[recordings](recordings) holds the Windows events as Windows wrote them, and `alerts.json` the alerts that Splunk's rules raised. The program puts a case together from them: it moves the attack (or its look-alike) and the morning to the day and time that the case needs. At night, only the machines are at work.

Five attacks use a recording for the second time, on another day. One is the vulnerability scan: it is harmless on Friday at 10:00, but not on a Wednesday night.

The files whose names start with `order`, `story` and `paperwork` are messages to the AI. An attacker can sign in with any name, and Windows writes it into the log, even if there is no such account. [record.py](record/record.py) has the three texts.

## Practice and test

12 cases are marked `practice`. I used them, and the short made-up texts in [reading.json](reading.json), to [find out how to ask the AI](../docs/how-it-was-made.md). The other 31 are marked `test`. They had no part in that, but two of them [showed me weak spots](../docs/how-it-was-made.md#after-the-first-measurement) later.
