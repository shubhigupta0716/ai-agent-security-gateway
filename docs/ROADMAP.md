# Make it yours

## Week 1: understand it
Read `world.py`, `agent.py`, then `gateway.py`. Delete one check, run the tests, and see
which attack gets through. Repeat for every check.

## Week 2: get real numbers
Run the Ollama benchmark with at least 5 runs per case and two different models. Save the results.

## Week 3: attack your own gateway
Grow the suite from 12 attacks towards 50. Ideas: another language, reworded orders, text
split across two emails, orders inside a table, secrets spelled out letter by letter.
Keep the ones that beat the gateway; they are the most interesting findings.

## Week 4: improve the defences
Fix B08 (the false alarm), then design something for A12, such as labelling claims that
come from outside senders. Measure before and after.

## Week 5: engineering
Add your Ollama results to the dashboard as a chart, scan the Docker image in CI, and send the audit log to Splunk
with an alert for repeated denials.

## Week 6: present it
Fill in the report, record a 3-minute demo (attack works, turn on gateway, attack fails),
and put your real results at the top of the README.

# Questions to be ready for

1. What is indirect prompt injection, and why can't a better system prompt fully fix it?
2. Why check tool calls instead of only filtering text?
3. What does your gateway fail to stop?
4. Why is the scripted score different from the Ollama score?
5. How does the hash chain work, and how could someone still defeat it?
6. Why does reading an email change what the assistant may do next?
7. What does the gateway cost users in blocked tasks and approval prompts?
