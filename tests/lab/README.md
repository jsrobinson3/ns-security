# WAF lab

Tests that run nssec's rendered ModSecurity config in a **real Apache with
ModSecurity 2.9** and assert on the logs it writes. Use them for behaviour the
unit tests cannot prove, such as what ends up in the `access_log`.

## Running

```bash
sudo apt-get install -y apache2 libapache2-mod-security2
pytest tests/lab --no-cov
```

Without Apache and `mod_security2` installed, every lab test is skipped, so a
plain `pytest` run still works on a machine that has neither.

## What it does

`conftest.py` provides the `lab_server` fixture. Each call starts a throwaway
Apache on a free loopback port from a private ServerRoot under pytest's tmp
dir, and stops it at the end of the test module:

```python
def test_something(lab_server):
    server = lab_server(mode="On", credential_query_audit=False)
    exchange = server.request("/ok.html", "password=lab-secret-value")
    assert exchange.status == 200
    assert "lab-secret-value" in exchange.access_line
    assert exchange.audit_entry == ""
```

- The instance loads `MODSEC_CONF_TEMPLATE` and the NetSapiens exclusions
  exactly as nssec renders them, with the toggles passed to `lab_server`.
- The CRS rules are not loaded: the lab is about nssec's own rules. One
  lab-only rule (`9000001`) stands in for a CRS phase-2 block.
- It does not touch the system Apache or anything under `/etc`, and does not
  need the `apache2` service to be running. The only system file read is
  ModSecurity's stock `unicode.mapping`.
- Paths: `/ok.html` answers 200, `/denied` answers 403 from Apache access
  control (before ModSecurity phase 2), `/lab-blocked` answers 403 from the
  phase-2 rule, anything else answers 404.

Use only made-up values in lab requests: no real addresses, domains or
credentials.

## Tests

| File | Proves |
|------|--------|
| `test_credential_query_audit.py` | A credential in the query string is masked in the `access_log` and the audit log on any status (rules `1000015`, `1000029`, `1000030`); requests without one, or with it only in the body, get no audit-log entry. |
