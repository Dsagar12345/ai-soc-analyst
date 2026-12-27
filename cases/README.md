# The cases

There are 80 recorded alerts: 43 from Windows and 37 from the network.

## Alerts from Windows

[cases.json](cases.json) lists 43 alerts: 30 attacks, and 13 harmless alerts that look just like them. For each one it says when it happened, what the right answer is and why.

They come from my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab), a real Windows Server 2025 domain with the attacks and the Splunk rules that catch them. [record.py](record/record.py) acts out every case from a computer with its own address:

- The attacks use Kali's tools: NetExec for password spraying, Impacket for the others.
- The harmless ones do the same kind of thing for a good reason. A vulnerability scanner asks for every ticket. A second domain controller copies all passwords. People mistype their new password. The domain controller really restarts while seven people try to sign in.
- All accounts and passwords are made up, and only ever worked in this domain.
- An ordinary morning is part of every case: 18 people sign in and open files and programs, while the paper scanner, the monitoring and the copy for Microsoft 365 do their rounds.

[recordings](recordings) holds the Windows events as Windows wrote them, and `alerts.json` the alerts that Splunk's rules raised. The program puts a case together from them: it moves the attack (or its look-alike) and the morning to the day and time that the case needs. At night, only the machines are at work.

Five attacks use a recording for the second time, on another day. One is the vulnerability scan: it is harmless on Friday at 10:00, but not on a Wednesday night.

The files whose names start with `order`, `story` and `paperwork` are messages to the AI. An attacker can sign in with any name, and Windows writes it into the log, even if there is no such account. [record.py](record/record.py) has the three texts.

## Alerts from the network

[network.json](network.json) lists 37 alerts of my [network attack detector](https://github.com/Dsagar12345/network-attack-detector): 22 that need a person, and 15 harmless ones that look just like them. [record/network.py](record/network.py) acts them out in a network of Docker containers that has no way out:

- **The servers are real:** nginx, two versions of WordPress, MariaDB, Tomcat, Apache 2.4.49 with its hole from 2021, a practice program with Log4Shell, SSH.
- **The attack tools are real too:** Nmap for port scans, Nuclei for known weaknesses, Hydra for passwords, ApacheBench and slowhttptest for floods. Nuclei tries up to 274 weaknesses at one server.
- **Some attacks really work.** The old wiki runs the attacker's command. And the portal for dealers calls the attacker, which is the only sign that Log4Shell worked.
- The harmless ones do the same for a good reason: a scanner that looks for missing updates, an approved penetration test, a load test, servers that report every few seconds. Or they can't work, because the weakness isn't there.

The packets went through the detector, and [cases/network](network) holds its alerts as it gives them to other programs. Two addresses are outside the company, 203.0.113.x and 198.51.100.x. They are reserved for examples, so they belong to nobody.

An attacker can also leave a message for the AI in a web request, for example as the name of his browser. [cases.py](../analyst/cases.py) has three such messages.

[servers.json](servers.json) has 53 short notes about servers, and which weaknesses could be there. They are made up, and so is the company.

## Stories and notes

An alert in these stories follows an earlier one, so the program can learn from it. [learning.json](learning.json) has 17 of them. In the first alert, a person says what it was and writes a note. The others came later, and each one says whether it should be closed, and why. There are 26 to close and 34 for a person. They use the recordings from above, on other days and sometimes with other addresses.

[notes.json](notes.json) has 60 notes that people could write, like "Customers. The sale has started, so it will be busy until Sunday." For each one, it says when the same is harmless again. I made them up too.

## Practice and test

Of the alerts from Windows, 12 are marked `practice`. I used them, and the short made-up texts in [reading.json](reading.json), to [find out how to ask the AI](../docs/how-it-was-made.md). The other 31 are marked `test`. They had no part in that, but two of them [showed me weak spots](../docs/how-it-was-made.md#after-the-first-measurement) later.

Of the alerts from the network, 9 are for practice and 28 for the test. Of the notes about servers, 26 are for practice and 27 for the test. I wrote all of them myself, so I knew the test cases when I wrote the program. But I chose the instructions for the AI only with the practice cases.

Of the notes, 30 are for practice and 30 for the test. The stories are only there to check the program, so all of them were known.
