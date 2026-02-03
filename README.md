# detection-rules-lab

A small lab for writing detection rules (Sigma-style YAML) and testing them against sample JSONL logs.

## What's inside

* rules/ : YAML detections (mini Sigma-style)
* test\_logs/ : sample process events (JSONL)
* matcher.py : matches rules against logs and outputs hits

## Run

python matcher.py --rule rules\\suspicious\_powershell\_encoded.yaml --log test\_logs\\process.jsonl --outdir reports

## Output

* reports/results.json

## Notes

This is a learning/demo matcher (not full Sigma). The goal is to show detection thinking + testing workflow.



\### Included detections

\- Suspicious PowerShell encoded commands

\- Credential dumping via LOLBins (rundll32 + comsvcs.dll)



