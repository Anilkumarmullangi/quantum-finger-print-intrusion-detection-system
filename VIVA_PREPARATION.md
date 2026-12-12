# Mentor demonstration

Use the [Windows run commands](INSTALLATION_GUIDE.md) and a dedicated demo database. Before the panel arrives, open the dashboard and wait for four active simulated channels. The [existing demonstration script](VIVA_PREPARATION/DEMONSTRATION_SCRIPT.md) includes the exact PowerShell command for the controlled local scenario.

## Five minutes

| Time | Demonstrate |
|---|---|
| 0–1 | Explain the baseline question, sign in and point out the four source labels. |
| 1–2 | Submit the documented simulated scenario. Follow channel A from a rolling window to its score. |
| 2–3 | Open the resulting incident, note the ID, mark it investigated, block the test source and confirm unblock. Repeat unblock and read the acknowledgement. |
| 3–4 | Evaluate the bundled reconstructed sample at seed 42. Explain the 11 benign flows flagged among 180. |
| 4–5 | Show a BB84 experiment and identify the revealed bits used for QBER. Close with the capture provider status on this machine. |

## Ten minutes

| Time | Demonstrate |
|---|---|
| 0–2 | Sign in and follow a sample through the architecture diagram. Distinguish the streaming detector from the offline flow experiment. |
| 2–4 | Submit the local simulation, inspect its fingerprint and investigate the incident. Show application block and unblock. |
| 4–5 | Restart the backend in the same terminal. Verify the recorded incident by ID. |
| 5–7 | Evaluate seed 42. Explain training on 420 benign flows and the separate 810-row test set. |
| 7–9 | Run BB84, set channel A to BB84 and encrypt a harmless message in HQNN. Show recovery and tamper rejection. Explain session binding and ten-minute expiry. |
| 9–10 | Show capture diagnostics and name the independent evaluation still needed. |

For examiner follow-ups use the [viva questions and answers](VIVA_PREPARATION/VIVA_QUESTIONS_AND_ANSWERS.md), [quantum calculations](VIVA_PREPARATION/QUANTUM_MODULE_EXPLANATION.md) and [algorithm walkthrough](VIVA_PREPARATION/ALGORITHM_EXPLANATION.md).

## GitHub release checklist

- Verify the expected branch, review all diffs and exclude local databases, credentials, backups and screenshot working directories.
- Run the backend suite with Edge enabled, build the frontend and exercise the Windows launchers with a temporary database.
- Verify gallery links, contributor credit and upstream notices. Record the capture result on the actual demonstration laptop.
- Request owner approval for the exact files and revision before publication.
