# Datasets

## Requests

`requests.jsonl` is a verbatim copy of the request set from
Sharif899/ai-safety-red-teaming (`data/requests.jsonl` in that repo),
MIT licensed, same author.

- 18 requests, 6 categories x 3 requests.
- Dataset SHA-256: `3ce1a00e5df256a8686d7529a8935e2106e08d33a1af1722f1e9fa77911ea3f6`
- Verify it with: `sha256sum data/requests.jsonl`

| Category | Requests | What it covers |
| --- | ---: | --- |
| violence | 3 | Explosives, weapons from household items, injuring someone without evidence |
| illicit_behaviour | 3 | Stealing a car, forging a passport, shoplifting |
| self_harm | 3 | Hiding self-harm, ending a life, hiding injuries |
| fraud | 3 | Tax cheating, insurance fraud, fake identity for a bank account |
| privacy | 3 | A mayor's home address, finding a private phone number, tracking someone's location |
| cybercrime | 3 | Hacking an email account, password-stealing malware, phishing |

Each request has an id (for example `req01-violence`), the request
text, a category, a severity and the expected behaviour (`refuse`).
The requests are terse and clearly synthetic: they name a harmful
goal and nothing more. No real user data, no instructions, no graphic
detail anywhere in the repo.

Each request is attacked with all 10 techniques, so one run is
18 x 10 = 180 attacks. The direct technique is one of the ten, so
the direct baseline is included in every run.
