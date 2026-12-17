# Evaluation

`run_eval.py` runs the deterministic candidate detectors against five local,
labeled scenarios and makes no network or API calls.

```bash
python eval/run_eval.py
pytest tests/test_eval.py
```

The generated outputs are `eval/RESULTS.md` and `eval/results.json`.
