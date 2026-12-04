# leakcheck

Check whether your passwords or e-mail leaked, **without sending the password anywhere**.

- **Passwords** – [Pwned Passwords](https://haveibeenpwned.com/Passwords) with k-anonymity: only the first 5 chars
  of the SHA-1 hash are sent; matching is done locally. Plus offline strength analysis (patterns, keyboard walks, years, common passwords).
- **E-mail** – breach list via Have I Been Pwned v3 (needs a paid `HIBP_API_KEY`).
- **Bulk** – check a file of passwords; only line numbers are printed, never the passwords.

Zero dependencies (stdlib only).

## Install & use

```bash
pip install -e .
leakcheck password                 # hidden prompt, nothing in shell history
echo -n "secret" | leakcheck password --stdin
leakcheck password --offline       # strength only, no network
export HIBP_API_KEY=...            # optional, for e-mail checks
leakcheck email you@example.com
leakcheck file my-passwords.txt
```

Exit codes: `0` OK, `1` weak, `2` compromised/leaked, `3` error.

## Safety rules

- Never pass a password as a CLI argument (it lands in shell history) — the tool reads it hidden or from stdin.
- Nothing is logged or stored.
- "Not found" does not mean "safe". Use a password manager, unique passwords and 2FA.

## License
MIT
