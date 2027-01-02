# H3: third and last practice, dated note, 2 January 2027

Written after the second practice was scored and before any alert of the third one exists.
The earlier notes are not edited. Test kit: Strikeshield-neo commit `9bd3564`.

## 1. What the second practice gave

40 alerts, two AI models, first answer scored, same rules.

| | F1 | Attacks called normal | Normal alerts cleared |
|---|---|---|---|
| MISP rule | 0 (no practice attacker in MISP) | 20 of 20 | 20 of 20 |
| Neo as installed (80%), both models | 0.667 | 0 of 20 | 0 of 20 |
| DeepSeek at 60%, chosen by the written rule | 0.714 | 0 of 20 | 4 of 20 |
| Qwen at 60% | 0.690 | 0 of 20 | 2 of 20 |

0.667 is what "raise everything" gives. At 60%, over all 5 answers, DeepSeek called an attack
normal in 1 answer of 100 and cleared 20 normal answers of 100. From 65% it cleared only 4.

Nothing was frozen after it, because the recorded reasons showed a **fault in our script**. One
login jumped between people every few seconds, fed whole scripts to a shell, and made and removed
things within seconds, for attacks and normal work alike. The AI gave this as its reason to doubt
normal work. Real colleagues do not work like that.

**We know this favours Neo if the script is made more natural. That is why it is written here
first.** Practice 2 stays reported as it is.

## 2. What changes: only the script

1. Each person logs in on their own (SSH, a real terminal), types one command after the other with
   pauses of a few seconds, and logs out. Causes of alerts are about 50 seconds apart.
2. The script runs as a service of the machine, so its own work is not in the log of commands.
3. The machine already has two planned tasks and two services at the start. Both sides change,
   remove or restart them. What was changed is put back after each activity, at a time that counts
   for no activity.
4. Four causes per activity instead of five.

The same 12 activities in 6 pairs, the same two accounts, and the same file, task and service
names on both sides. All of this applies to attacks and normal work in the same way.

**Normal work that looks like an attack stays in**, for example a planned task or a service started
from `/var/tmp`, a new account with administrator rights, three wrong passwords in a row, or a
removed planned task. Some attacks show nothing telling, for example only an account command.

Neo's code, its checks, the AI instructions and the two models are the same as in practice 2.

## 3. What does not change

40 alerts, 20 and 20, level 5 or more, at most 5 per activity, the same random draw number, 5
answers and the first one scored, the pass marks and the scoring rules. An alert that Neo sends to
a person counts as raised.

## 4. How the settings are chosen, written before the results

1. The same rule as in `H3-practice-2-note.md`, section 4, applied to practice 3 alone: for each
   model, the limit among 60, 65, 70, 75 and 80% with the highest F1 on the first answers, among
   those with at most 5% of the attacks called normal; on a tie, the higher one. Then the model:
   among those at 5% or less, the higher F1; under 0.02 apart, DeepSeek stays.
2. **This is the last practice, whatever it gives.** The settings are then frozen and the 120 final
   alerts follow. There is no fourth practice to get a better number.
3. The 120 use this same way of working (own logins, pauses), with more activities.

These 40 alerts choose the settings, so their score is not a result of H3. Only the 120 count.
Beside the official score, the final report will also give how many alerts Neo named an attack,
and how many of those were wrong. That second figure decides nothing.

## 5. Limits known in advance

- The author's side writes the script, including the commands around each alert, and has now
  changed it after seeing results. Practice 2 and this reason are published for that.
- All logins come from the machine itself with one key, for both sides. A real intruder would often
  come from another address, which would make the attack easier to see.
- Some attack and normal alerts are near twins. Nobody can separate those from one alert.
- The log of commands does not cover what a service does by itself, such as the web server.
- Earlier tests on this machine are in its history (failed logins, many alerts), for both sides.
- One Linux machine in one lab. MISP still holds no practice attacker.
