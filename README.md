# Brute Force Log Summary

A dependency-free Python script that counts valid IPv4 addresses on lines
containing the text `Failed login`. Addresses with at least the configured
number of failures are included in a JSON summary. Counts are simple review
cues, not proof of an attack, and the script does not monitor, block, or
integrate with a firewall.

## Requirements

- Python 3.8+
- No third-party dependencies

## Run on Windows

The bundled sample path is resolved next to the script. An output path is
required, and existing output files are never overwritten:

```powershell
python brute_force_detector.py --input sample_logs.txt --output report.json
python brute_force_detector.py --input sample_logs.txt --output report.json --threshold 5
```

The default threshold is 5, inclusive. Counts from 5 through 9 are labeled
`Medium`; counts of 10 or more are labeled `High`. These are illustrative
volume bands, not an assessment of attacker intent or risk.

The bundled sample uses synthetic events and documentation-only IPv4
addresses. Missing or unreadable inputs and existing output paths produce an
error and a nonzero exit code.

## Tests

Run the standard-library tests with:

```powershell
python -m unittest discover -s tests -v
```

## Limitations

This is a simple text-marker counter, not a time-window detector, credential
stuffing classifier, SIEM, or firewall control. It examines the first valid
IPv4 address on each matching line and only recognizes `Failed login`.
