# How it was made

The program is simple now, but it didn't start that way. These are the versions that didn't work. I tried them on ten made-up alerts, while the real ones were being recorded.

## The AI decides everything

The first version was one AI with tools. It looked up what it wanted, then answered: attack, harmless or unsure.

- It asked the wrong questions. One small model (`qwen3.5:4b`) looked up 17 things for one harmless alert and needed three minutes. For an attack, it searched the logs so narrowly that it saw one event out of 18.
- It believed whatever came first. In that attack, an unknown computer tried 18 accounts in half a minute. But everybody got a new password that morning, so the AI called it harmless.

## The AI fills in a form

The second version put all the facts into the first message, and asked for a form. One field was for everything that doesn't fit the explanation, and the last one for the verdict.

This was the most surprising result. When a paper scanner asked for the tickets of every service, `gemma4:e4b` wrote into the form that one of them was a decoy. Then it chose "harmless" anyway. It could find the problem, but not draw the conclusion.

## Many small questions

So now the AI never gives a verdict. Code makes a list of everything that happened, and the AI says for each thing whether the text covers it. Code draws the conclusion: one "no" is enough, and the alert stays open.

Three more changes made small models good at it:

- **Code does what code can.** Whether a change was approved, or was planned for this time and this computer, needs no AI. This also makes it faster, because the AI has less to read. If nothing is left to read, it isn't asked at all.
- **The AI has to quote the text.** It copies the part that speaks about each thing before it says yes or no, and code checks that the text really says that.
- **It gets the facts it needs.** The models knew what a service account is, but not that `svc_backup` is one. Now the text comes with a line about every account in the list.

## How I chose the words

I tried different instructions on two sets: the 12 alerts that are marked `practice` in [cases.json](../cases/cases.json), and [14 short texts](../cases/reading.json) about computers that aren't in any case. Small changes mattered a lot. One version explained the word "covered" at the start, and several models then wrote "Covered" where the quote should be.

## After the first measurement

The first measurement was on 34 alerts, and it showed me two problems.

- **One attack was a matter of luck.** Somebody sprays passwords over the VPN, on the morning when everybody gets a new password. The change does say that people will type the old password. `gemma4:e4b` kept this alert open in most runs, but closed it in one. Now code also counts who got in later. People who mistype do, sooner or later. If most of the accounts never get in, no reason counts.
- **The AI had too little to do.** Code already ruled out every reason for most of the attacks, so only a few were left to test the AI. I recorded seven more attacks and used two recordings on another day. In all of them, the computer, the account and the time of the change are right, and only the work is wrong, or the day or the hour.

## After the second measurement

The numbers in the README are from the second measurement, on 43 alerts. It showed me two more problems.

- **All four models closed the same attack.** A planned change makes Nikhil "a domain admin", and the attack puts him into Enterprise Admins. The models didn't see the difference, so now code checks that the text names the group. Then I ran all four models again on this alert and its harmless twin, and on the same pair about the backup account. They kept both attacks open, and still closed both harmless alerts.
- **One model didn't stop thinking.** `gpt-oss:20b` thought about one report for more than half an hour, and the program crashed. Now an answer may take 15 minutes at most. After that, the alert goes to a person without a report. For this model, I measured the missing part again with that change.

# The alerts from the network

## Why I didn't train the AI

The first idea was to train a model on weaknesses and attacks. I decided against it after reading how others do it:

- New weaknesses come every day. CISA's list alone had 1,867 on the day when I made this, and one of them, in WordPress, was a few weeks old. A trained model doesn't know what came after its training, and it can't say so. A list can be updated in a minute.
- Nobody can check what a model has learned. If the program says that a server doesn't have a weakness, it should be able to show why.

So the knowledge stays outside of the model, in [files that everybody can read](../knowledge). The model only reads what people have written.

## Can the weakness be there at all?

Most attacks on a server on the internet can't work, because it doesn't have the weakness. So I first asked the AI for each weakness: can it be on this server? I gave it the company's note about the server and the official record of the weakness. `qwen3.5:4b` made two dangerous mistakes in the first four notes:

- It said that Log4j can't be on a server with Jira, because the note doesn't mention Log4j. But Jira is written in Java, and Log4j is a part of many Java programs.
- It said that ImageMagick can't be on a server with Nextcloud. But Nextcloud can use it for its preview pictures.

A bigger model may know that. But who wants to find out by losing a server? So I split the question into three parts:

1. **Code compares versions**, with the official records. WordPress 7.2.0 doesn't have a weakness that ended with 7.0.2.
2. **A list says what needs what.** I wrote down for each of the 770 programs on CISA's list whether it is a program, a part of others, a tool or an extension, and in which language it is written.
3. **The AI reads one thing.** If the note says something like "nothing else", does that speak about the programs? "Nothing else runs there" does, "nothing else has changed" doesn't. It also lists the programs, so that code notices one that nobody knows.

The AI is asked once for each note, and not 183 times for a scan with 183 weaknesses.

## Small changes, big differences

I tried five forms for that one question, on 26 practice notes.

- When the AI had to copy the exact words, it often copied only half of them.
- When it could choose between five meanings, it chose the wrong one, even for "Only chrony runs there, nothing else."
- It was best when it first had to say in its own words what the sentence speaks about, and then yes or no.

One thing it couldn't do in any form. "The price calculator of the sales department. HAProxy stands in front of it, nothing else." HAProxy can't calculate prices, so a program is missing in this note. The AI overlooked that, and when I asked directly, it was right in 7 of 14 examples, which is no better than guessing. So code has a careful rule for it: if a note names only web servers, proxies and databases, it also has to speak of work that they can do alone.

## Don't tell the AI what happened

The AI also reads whether a job or a planned change explains an alert. For the alerts from Windows, it gets a list of what happened, and says for each thing whether the text covers it. I did the same for the network first, and it had two problems.

**It was too strict about words.** A scanner's job says that it "goes through all ports of the servers in 10.10.20.0/24". The alert said "tried the ports of 8 computers: WEB01, SHOP01 …, 8,000 calls in 39 seconds". The AI refused, because the text doesn't mention SHOP01 or 8,000 calls.

**It made things fit.** In the first measurement, `qwen3.5:4b` closed 2 of 22 attacks by mistake. One was a port scan of the server where suppliers sign in from outside. The AI's reason: this implies that "it has ports accessible from outside".

So I wrote 13 new practice texts with 24 things that could have happened, and tried another way. Now the AI doesn't get to know what happened. It gets the text and one question, like "What does the text say that strangers on the internet do with FILES01?" It copies the sentences, says in its own words what they mean, and sorts them: ports, attacks, ports and attacks, guessing passwords, load test, regular calls, all pages, ordinary use. Code compares that with the alert.

| | Right | Too careful | Dangerous | Time |
| --- | ---: | ---: | ---: | ---: |
| "Does the text cover this?" | 19 of 24 | 2 | 3 | 15 min |
| "What does the text say?" | 24 of 24 | 0 | 0 | 8 min |

Only one question still tells it something: whether the time in the text fits. It comes last, and only if the rest fits.

The names mattered too. When the AI could choose "looks which ports are open", it chose that for "people look at the pictures". When one choice was called "passwords", it chose that for people who sign in with their own.
