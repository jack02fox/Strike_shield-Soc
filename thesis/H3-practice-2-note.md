# H3: second practice, dated note, 2 January 2027

Written after the first practice was scored and before any alert of the second one exists.
`H3-practice-note.md` and its addition are not edited. Test kit: Strikeshield-neo commit `e4a69c3`.

## 1. What the first practice gave

40 alerts, two AI models, first answer scored. Neo sent all 40 to a person: no attack missed, no
normal alert cleared, F1 0.667 for both models. That is the same as raising everything, so it
shows nothing in Neo's favour. The MISP rule scored 0, as expected with no practice attacker in
MISP. By the written rule DeepSeek stays, but this tie says nothing about quality.

Two causes were found in the recorded reasons:

- The AI often judged normal alerts harmless, but with 60 to 72% certainty. Neo clears an alert
  only from 80%. The AI said that nothing showed who did the action.
- **A fault in our script:** 33 of the 40 alerts held a name that appeared only in attacks or only
  in normal work (for example `h3dev`). A reader could have used it. Those alerts are not used again.

## 2. What changes

1. **Neo is shown more.** A new check, `just_before`, gives the AI the commands that logged-in
   people ran on the same machine in the 2 minutes before the alert, from logs Wazuh already
   keeps. It is off in the installed Neo.
2. **The two people get the same commands** on their sheet in the final test.
3. **A new script with fair names.** 12 activities in 6 pairs. Each kind of alert is caused once
   by an attack and once by normal work, with the same accounts, file names, task names and
   service names on both sides.

| Kind of alert | Attack | Normal |
|---|---|---|
| Wrong sudo password | An intruder on a colleague's account | A colleague mistypes or is not allowed |
| Missing web pages | Someone looks for forgotten secret files | A browser asks for old pages |
| Planned task of the machine | An intruder hides one | The administrator edits one |
| A person's own planned task | An intruder hides one | A colleague plans a script |
| New accounts | An intruder makes them | New colleagues arrive |
| A service fails | An intruder's own service | The administrator's service |

4. **Dropped:** wiping or rotating the web log (one alert each) and killing the web server (none).
5. Both models run at the same time, and answers of VirusTotal and AbuseIPDB are asked once and
   kept. In the first practice DeepSeek used live answers and Qwen the kept ones.

## 3. What does not change

40 alerts, 20 and 20, level 5 or more, at most 5 per activity, the same random draw number, 5
answers and the first one scored, the same two models, the pass marks and the scoring rules.
Each alert is scored alone.

## 4. How the settings are chosen, written before the results

1. For each model, the certainty needed to clear an alert is chosen among 60, 65, 70, 75 and 80%:
   the one with the highest F1 on the first answers, among those where at most 5% of the attacks
   are called normal. On a tie, the higher one.
2. Then the published rule chooses the model: among models at 5% or less, the higher F1; if the
   difference is under 0.02, DeepSeek stays.
3. Everything is then frozen for the 120 final alerts.

These 40 alerts choose the settings, so their score is not a result of H3. Only the 120 count.

## 5. Limits known in advance

- The author's side writes the script, **including the commands around each alert**. Some attacks
  come with no telling command, and some normal work with commands attackers use too, but the
  choice is ours.
- The same work can look the same. Some attack and normal alerts are near twins (for example the
  same account command with nothing before it). Nobody can separate those from one alert.
- The log of commands does not cover what a service does by itself, such as the web server. The
  new check helps on machines people log in to, much less on web attacks.
- An intruder can run harmless-looking commands on purpose. Not tested here.
- All of it runs under one login on one Linux machine in one lab.
- MISP still holds no practice attacker. The comparison with MISP counts only in the final test.
