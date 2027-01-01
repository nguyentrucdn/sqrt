# Bank hacks 2026

Research date: 2027-01-01. Goal: learn how banks were recently breached and what that means for the scanner.

† marks details taken from search summaries or secondary reports, not a full read of the original. Several cases are days old and still under investigation. This report was written by Claude; the Korean attacker reportedly used Claude Code, an Anthropic product.

## 1. Main conclusions

1. **The best-explained cases are login and approval failures, or access through a supplier.** They are not exotic exploits.
2. **Most causes are still secret.** One industry tally found no public first step for 590 of 808 financial-sector incidents in 2026.
3. **Attackers now move money through instant payments,** which leave little time to stop a transfer.
4. **AI use is established by investigators in the Korean attacks.** In several other cases it is claimed without published evidence.
5. **A scanner could help with some of these,** mainly custom portals and approval flows. It could not have stopped impersonation or a supplier's compromise alone.

## 2. Thefts of money

| Bank | What happened | Cause | Confidence |
|---|---|---|---|
| **Crédit Mutuel Arkéa**, France, Nov | About €100M (provisional) sent by instant payment from the bank's own account | Attackers came through a supplier; fake account numbers were used in a subsidiary's name. The supplier compromise was spotted 27 Oct, transfers began 1 Nov and were found 3 Nov | Bank's president, via [Silicon](https://www.silicon.fr/cybersecurite-1371/credit-mutuel-arkea-le-president-decrit-une-cyberattaque-inedite-230275) |
| **Bank of Maharashtra**, India, Dec | Rs 92.54 crore (about $10M) in 1,113 transfers. Reported fully recovered† | Police suspect abuse of one-time codes and two-person approval. Not proven | Police, via [TSL](https://terrasystemlabs.com/post/bank-cyber-attacks-december-2026) |
| **Bank Jambi**, Indonesia, Feb | Rp144.82 billion (about $8.8M) from 6,609 accounts, moved to crypto. Customers repaid† | Technical cause not published | Police, via [Indata](https://www.indatanews.com/law-crime/1176/jambi-police-uncover-digital-bank-heist-rp14482-billion-converted-into-crypto-assets/)† |
| **Maybank Singapore**, Dec | S$227,000 from 138 customers; about 1,160 affected†. Reimbursed | One login weakness let the attacker start transactions; **another bypassed the second login step** | **Regulators confirmed**: [MAS and CSA](https://www.mas.gov.sg/news/media-releases/2026/mas-and-csa-work-with-financial-institutions-to-reinforce-cyber-defences) |
| **Fio banka**, Slovakia, Dec | About €500,000 from about 30 accounts | Not stated | Bank, via [TSL](https://terrasystemlabs.com/post/bank-cyber-attacks-december-2026) |

Binance's $6.3 billion theft is often called a bank heist, but it is a crypto exchange. See `breach-trends.md`.

## 3. Thefts of data

| Bank | What happened | Cause |
|---|---|---|
| **Shinhan Bank**, South Korea, Sep | About 25,000 customers' details, including income and loan limits | The bank says access "bypassed authentication" on a **loan-broker portal** ([Kyunghyang](https://www.khan.co.kr/en/article/202610011825017/), [Herald](https://biz.heraldcorp.com/article/10891096)) |
| **International Bancshares**, US, Nov | Names, account and Social Security numbers, then extortion | Attackers **impersonated staff** and reached an offsite cloud account ([SEC filing](https://www.sec.gov/Archives/edgar/data/0000315709/000110465926135614/iboc-20261202x8k.htm)) |
| **Maerki Baumann**, Switzerland, disclosed Dec | Archived client and employee data | An IT supplier. Press reports a misconfiguration, not confirmed by the bank ([finews](https://www.finews.com/news/english-news/74756-maerki-baumann-cyberattack-data-breach-private-bank-zurich-it-provider))† |
| **BRED Banque Populaire**, France, Dec | Data of under 3% of customers† | Not disclosed |
| **Marquis**, US supplier, breached Aug 2025 | At least 672,000 people across 74 or more banks and credit unions† | Ransomware. Marquis blames its SonicWall firewall supplier in a lawsuit; not independently confirmed ([SecurityWeek](https://www.securityweek.com/marquis-data-breach-affects-672000-individuals/))† |
| **Bank of Valletta**, Malta, Dec | Customer data breach confirmed, scope unknown† | Not disclosed |

**Not confirmed as breaches:** BNG Bank and Ayvens Bank in the Netherlands shut services as a precaution in late December. BNG was still investigating whether anyone got in ([NL Times](https://nltimes.nl/2026/12/29/possible-hacks-dutch-banks-bng-ayvens-nibc-also-experiences-login-issues))†.

## 4. Was AI involved?

| Case | Evidence |
|---|---|
| **South Korean banks**, Sep-Oct | **Strongest.** CrowdStrike analysed the attacker's AI sessions and servers: the open-source tool ARTEX used with Claude and other models. Assessed with moderate confidence as a financially motivated Chinese speaker ([Reuters via Taipei Times](https://www.taipeitimes.com/News/front/archives/2026/10/09/2003865655)) |
| **Arkéa** | The president says AI was "very probably" used. No evidence published |
| **Maybank** | No official link to AI |

**Repeated claims to handle carefully**
- "Nine Korean banks breached": Reuters says at least nine were **targeted**, by disclosure or local reports. Confirmed leaks include Shinhan (about 25,000 people) and KB Kookmin (119).
- "68,000 people affected": traced to one press report; not confirmed.
- "A 26-year-old hacker": CrowdStrike calls this likely, and no identity is verified. I found no report of an arrest.

## 5. The wider picture

[MATT Research](https://www.matt.security/blog/bank-hacks-2026) counted 808 financial-sector incidents made public in 2026, 213 of them at banks and credit unions.

- First step known in 218: **115 from a software or settings flaw, 95 from a tricked person or stolen login,** and 8 traffic floods.
- 215 of the 808 involved an outside supplier.

MATT sells security testing, and its page also shows totals of 791 and 889. Treat these as indicative. It also says part of the year-end jump is because recent notices are easier to find.

**Cash machines and cards.** The FBI counted over 700 malware cash-out attacks on US ATMs in 2025, costing more than $20 million ([FBI](https://www.ic3.gov/CSA/2026/260219.pdf))†. Android malware that relays card taps to criminals also continues to spread ([Kaspersky](https://www.kaspersky.com/blog/nfc-gate-relay-attacks-2026/55116))†.

## 6. What this means for the scanner

These are my inferences.

| Lesson | Case | Scanner check | Release |
|---|---|---|---|
| The server must enforce every login step | Maybank, Shinhan | Map each step, then try reaching the final action without it | Flag 1, confirm 2 |
| Two approvals need two separate people | Maharashtra (suspected) | Check one account or session cannot create **and** approve | Flag 1, confirm 2 |
| Forgotten partner portals need equal protection | Shinhan | Compare routes in code with live routes; flag weaker login | Flag 1, confirm 2 |
| Limit what one client can look up | Shinhan | Flag bulk-lookup routes without limits | Flag 1 |
| Supplier access should be narrow | Arkéa, Maerki Baumann | List integrations, keys and their permissions in code | Partial, 1 |

**Added to the inventory as A10, in the release 1 core set:** "Skipping a required step or approval" (login second step, payment confirmation, two-person approval). It maps to CWE-304 and CWE-841. It overlaps A4 and H2 but has its own test.

**Out of reach:** staff impersonation, fraud monitoring, payment limits at run time, ATM hardware and a supplier's own systems.

**Permission matters.** Banks are heavily regulated. Never point active tests at a bank's live systems without written authorisation, even as a customer. The scanner suits banks' own teams and their software suppliers, in test environments.

## 7. Open gaps

- Full technical reports are missing for nearly every case.
- I could not open CrowdStrike's report or BleepingComputer's coverage of the Korean attacks, so the exact weaknesses there are unknown beyond Shinhan.
- December cases may change quickly.
