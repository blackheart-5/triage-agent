# Limitations

Known limits of the system and of its evaluation. Anything a phase could not deliver is recorded
here instead of being faked.

## Current limits

- Candidate thresholds are simple fixed counts and 10-second windows, so the
  measured Zeek smoke run does not establish recall or precision.
- The repository does not ship a full MITRE ATT&CK STIX bundle. Run
  `scripts/fetch_attack.py` before requiring technique-ID verification.
- Live Anthropic output is not replayable unless captured as a test transcript.
- The deterministic CLI mode confirms candidates based on detector evidence; it
  does not independently establish attacker intent.
