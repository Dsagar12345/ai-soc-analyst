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
