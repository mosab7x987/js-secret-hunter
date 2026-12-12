# Contributing

1. Fork and create a feature branch.
2. Keep the zero-dependency rule: standard library only.
3. New patterns go in `jshunter/patterns.py` with a severity, a
   description, and a test using an obviously fake value.
4. Generic heuristics must pass the entropy/placeholder filter design:
   think about false positives before adding them.
5. Never commit a real secret, even in tests or examples.
6. Open a pull request describing the pattern and its false-positive risk.
