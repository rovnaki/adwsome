# Contributing

Thanks for taking a look at `adwsome`.

## Development setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev,shadow]'
```

## Tests

The test suite is offline: it builds and parses SOAP documents and uses fake
connections, so no domain controller is required.

```bash
python -m unittest discover -s tests -v
```

Keep changes covered by tests where practical. Please do not commit real
credentials, domain controller addresses, Kerberos caches, certificates, or
collected BloodHound output; `.gitignore` excludes the common cases.

## Pull requests

- Keep command syntax consistent with the existing `module {action}` layout and
  the shared authentication flags.
- Update `README.md` for the landing page and `docs/COMMANDS.md` for user-visible commands or flags.
- Run the tests and `python -m build` before opening a pull request.
