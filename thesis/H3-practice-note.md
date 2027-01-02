# H3: note before the practice alerts

Written on 1 January 2027, accepted by the author and published on 2 January 2027, before the
first practice alert.

No H3 practice or test alert exists on this date. The questions, scoring and pass marks of
`H3-scoring-rules.md` (23 and 25 December 2026) are not changed.

## 1. What is tested

| Item | Value |
|---|---|
| Neo version | Strikeshield-neo `131cad7`, installed on 1 January 2027 |
| AI model | `deepseek/deepseek-v4.1-flash-1214`, through OpenRouter, temperature 0 |
| Compared on the practice alerts | `qwen/qwen4-35b-a3b` |
| Extra checks on | `many_sources`, `whole_text`, `old_logs`, `domains`, `guides` |
| Alert history | only up to the time of the alert |
| Test kit | `eval/h3/` of Strikeshield-neo, branch `claude/project-thread-lorb8i`, commit `9bbe981` |

The old model, GPT-4o mini, is shut down by OpenAI on 14 January 2027. OpenRouter picks the
company that runs the model, so it can vary during the practice. It is fixed before the 120
final alerts.

## 2. How the model was chosen, and its weak point

On 1 January, six models answered the same 40 older lab alerts (20 attack, 20 normal), with a
rule written before the results. These alerts are not used in H3.

| Model | Attacks the AI saw | Attacks Neo called harmless | Normal called attack |
|---|---|---|---|
| DeepSeek v4.1 Flash | 20/20 | 3 | 0 |
| Qwen 4 35B | 20/20 | 1 | 1 |
| GPT-4o mini | 20/20 | 2 | 2 |
| gpt-oss-120b | 20/20 | 4 | 5 |
| Mistral Small | 20/20 | 7 | 5 |
| GPT-6 Luna | 18/20 | 0 | 1 |

- The rule's first line drops a model that calls more attacks harmless than GPT-4o mini.
  DeepSeek has 3, GPT-4o mini 2. DeepSeek stays only because the last line counts a
  difference of 1 or 2 as equal. Read strictly, Qwen would have been chosen.
- MISP was down: 29 of the 40 alerts had a failed lookup, the same for every model.

So the practice decides between the two, by this rule: among the models that call at most 5% of
the practice attacks normal, the higher F1 on the first answer. If the F1 differs by less than
0.02, DeepSeek stays. If neither meets the 5%, settings are tuned on the practice alerts and
both run again. The choice is then frozen before the final alerts.

## 3. Changes to Neo since the rules of 25 December

All made before any H3 alert. The first three change verdicts, the fourth changes what the
model reads.

1. Unsure answers go to a person, never "looks harmless" (28 December).
2. Text that reads like an order to an AI is never "looks harmless" (28 December). **The two
   trick texts of the H3 injection test were known when this was written.** A good result shows
   that plain orders are stopped, not that the AI resists tricks. On 40 made-up cases with an AI
   that obeys everything, 16 still passed.
3. Several threat sources are asked, and text that was not fully read is never "harmless"
   (decided 1 January). Both can send more alerts to a person.
4. Passwords, mail addresses, phone numbers, machine names and Windows accounts are hidden
   before an alert goes to the model (1 January).
5. A wrong MISP entry naming the operator's laptop was removed (1 January).

## 4. Which alerts are used

- **Only alerts of Wazuh level 5 or more**, in the practice and in the final test. The victim
  logs every command it runs at level 3. In the H1 logs, 1,771 of 2,176 alerts (victim, and
  Suricata's own) were ones Neo closes without the AI, mostly this noise. Counting them as
  attacks would measure the noise, not Neo. This limit was set after looking at the H1 logs and
  before any H3 alert. H3 therefore says nothing about attacks seen only below level 5, which
  includes most raw Suricata alerts.
- **10 activities**, one after the other on the victim, at most 5 alerts from each. The truth is
  the run sheet the script writes.

| Attack | Normal |
|---|---|
| A stolen account tries to become administrator | The administrator mistypes a password |
| Someone looks for forgotten secret files on the website | A browser asks for missing pages |
| The web log is wiped | The web log is rotated on purpose |
| The web server is killed | A test service is broken |
| A downloaded "update" runs and installs a task | The administrator tries a backup task |

- No scan and no SSH guessing in the practice, so that the automatic block stays out of it.

## 5. Limits known in advance

- The activities are scripted by the author's side, in one lab, on one Linux machine.
- MISP does not hold the practice attackers, so the MISP rule will find almost nothing. The
  practice only tunes Neo and chooses the model. The comparison with MISP counts only in the
  final test, where MISP is loaded first as the rules say.
- The two people are not needed for the practice. They must be someone other than the author.
