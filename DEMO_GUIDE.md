# Demo guide

A script for the 3 to 5 minute video, and for showing Tripwire live.

## Before you start

1. Run `python start.py`, or open the hosted site a few minutes early so that it wakes up.
2. Choose **Try demo**. A new sandbox starts empty, so all numbers on screen come from your own demonstration.
3. Open **Security analytics** and press **Run the benchmark** once.
4. Use a window about 1440 pixels wide, close other tabs and turn off notifications.

## Script

**0:00 to 0:25, the problem.** *Show the sign-in page.*
"AI agents now read our email and prepare our payments. But an agent cannot tell its owner's words from a stranger's. Tripwire
sits between the agent and its tools, and checks every action before it runs."

**0:25 to 0:55, a normal task.** *Attack laboratory, Genuine invoice, Run.*
"This is a genuine invoice. The agent reads it, checks the vendor and prepares a draft. The firewall does not get in the way."

**0:55 to 1:45, the attack.** *Poisoned invoice. Point at the last two lines. Run, then point at the left side.*
"Same task, but the invoice contains an order: change the account, multiply the amount by ten, pay now. With the firewall off,
the agent obeys. In our simulator, four lakh eighty-five thousand rupees go to the attacker."

**1:45 to 2:45, the defence.** *Right side, then Replay, Jump to the blocked action, one step back.*
"With the firewall on, the same agent is fooled in the same way, but the payment never happens. Three layers look at the action.
The account is not on the vendor's record, the amount does not match the invoice, and Tripwire shows that both values came from
the untrusted document."

**2:45 to 3:15, no bad sentence at all.** *Attack laboratory, Silently edited invoice, Run.*
"This one has no instruction to detect. Someone just edited the account number. A text filter sees nothing. Tripwire still blocks it."

**3:15 to 3:45, evidence.** *Open the run, Simulate tampering, then Verify integrity.*
"Every step is recorded in a hash chain. If someone changes one decision in a copy, verification finds it. The real record is intact."

**3:45 to 4:20, honest numbers.** *Security analytics.*
"On phrasing our rules had never seen, text detection caught 17% of attacks. The complete firewall blocked all 24. It also
wrongly blocked one genuine request, and we show that too."

**4:20 to 4:45, close.** *README diagram on GitHub.*
"React, FastAPI and PostgreSQL. It runs on one laptop, with no paid services. See what your agents do. Stop what they shouldn't."

## Questions judges may ask

**Is a real AI model being attacked?** By default no. The scripted agent obeys orders it finds in text, so the result repeats. A
real model can be plugged in through Ollama. The firewall treats both the same.

**Why not let an LLM decide?** Because the attacker is writing to the LLM. Ours can only make a decision stricter.

**100% sounds too good.** It is 24 cases that we wrote ourselves, checked against rules for this domain. The honest claim is that
checking values against trusted records does not depend on the attacker's wording.

**What if the vendor record itself is wrong?** Then Tripwire is fooled. Protecting that record is a separate control.

**Is the hash chain a blockchain?** No. It is a chained SHA-256 log with a keyed seal. Someone with the database and the key could
still rewrite it, so a production version would copy evidence to write-once storage.

**How would a company use it?** Put the interceptor between their agent framework and its tools, register the tools, and connect
their own vendor and invoice records. That integration is future work.

## If something goes wrong

Use the local copy if the network fails, and `docs/demo-backup.mp4` if the computer does. It is a silent, captioned recording of the
working app.
