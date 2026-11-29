# Blind cases

These 72 cases, z001-z072, are for a blind run. Their answers were never published in plain. Each case publishes its
answer only as `answer_commitment` (README, "Answers as commitments"; the method is in `tools/answer_seal.py`).

What they test. Each case combines three choices, one for each step of Section 4.3:
- step 1: a clean check member, or a check member with a member the draft does not allow;
- step 2: zero to three evidence entries, each an item held that verifies, an item not held, an item whose format
  never verifies, or an item whose format the policy does not list;
- step 3: the rule `urn:example:verdict-record:rule:at-least` over two random integers in body, with the stated result
  right or wrong, or a rule the checker does not hold.
The numbers, identities and texts are random. No case has the structure of an open case.

How the answers were written. From the draft's rules, by the generator that made the case, never by a checker: the
state is refused when a step FAILs, held when a step is NOT RUN and none FAILs, and released otherwise; the check
names the first step that FAILed, else the first that could not run. The reference checker was then run on every
case as a check of those answers, and gave them on all 72. The generator is held outside this repository, because it
holds the answers.

Inputs. A case holds the record, the evidence items, the upper time bound and the policy. It needs only
`held/test_suite.py`.

Limits, stated.
- The reference checker `vrcheck.py` is in this repository. Anyone can run it on these cases. A matching answer
  shows agreement with the reference, not that a checker was written without it.
- The cases test only the three steps and how their results combine. They do not test Sections 2.1-2.3, binding to
  evidence, citation, or policy members. The open cases test those, and their answers are public.
- The commitments can be opened only with Sencor's reveal. If Sencor loses the salts, no one can check a run.
