"""Lab: credentials in the query string are masked in the Apache access_log.

Runs the rendered exclusions in a real Apache + ModSecurity 2.9 and reads the
logs it writes.  Covers rule 1000029 (force an audit-log entry when the query
string carries a credential argument) together with the masking rules 1000015
(phase 2) and 1000030 (phase 1).

The secret below is a made-up lab value.
"""

import pytest

from nssec.modules.waf.config import CREDENTIAL_ARG_NAMES

SECRET = "lab-secret-value"
MASK = "*" * len(SECRET)


@pytest.fixture(scope="module")
def server(lab_server):
    """The default deployment: blocking mode, default toggles."""
    return lab_server(mode="On")


@pytest.fixture(scope="module")
def server_without_rule(lab_server):
    return lab_server(mode="On", credential_query_audit=False)


class TestSuccessfulRequestIsMasked:
    """The gap the rule closes: a 200 is not 'relevant' to the audit engine."""

    def test_get_with_password_answering_200_has_masked_access_log_line(self, server):
        exchange = server.request("/ok.html", f"username=lab&password={SECRET}")

        assert exchange.status == 200
        assert SECRET not in exchange.access_line
        assert f"password={MASK}" in exchange.access_line
        # Only the credential is masked; the rest of the line is as sent.
        assert "GET /ok.html?username=lab&" in exchange.access_line

    def test_its_audit_log_entry_is_masked_too(self, server):
        exchange = server.request("/ok.html", f"password={SECRET}")

        assert exchange.audit_entry, "rule 1000029 should have forced an audit-log entry"
        assert SECRET not in exchange.audit_entry
        assert 'Sanitised-Args: "password"' in exchange.audit_entry

    def test_response_is_not_altered(self, server, server_without_rule):
        with_rule = server.request("/ok.html", f"password={SECRET}")
        without_rule = server_without_rule.request("/ok.html", f"password={SECRET}")

        assert with_rule.status == without_rule.status == 200
        assert with_rule.body == without_rule.body == b"ok\n"

    def test_404_is_masked(self, server):
        """404 is excluded from SecAuditLogRelevantStatus, like 2xx."""
        exchange = server.request("/missing", f"password={SECRET}")

        assert exchange.status == 404
        assert SECRET not in exchange.access_line

    @pytest.mark.parametrize("name", CREDENTIAL_ARG_NAMES)
    def test_every_credential_argument_name(self, server, name):
        exchange = server.request("/ok.html", f"{name}={SECRET}")

        assert exchange.status == 200
        assert f"{name}={MASK}" in exchange.access_line

    def test_name_is_matched_case_insensitively(self, server):
        exchange = server.request("/ok.html", f"Password={SECRET}")

        assert f"Password={MASK}" in exchange.access_line

    def test_any_endpoint(self, server):
        exchange = server.request("/some/other/path", f"client_secret={SECRET}")

        assert SECRET not in exchange.access_line

    def test_detection_only_mode(self, lab_server):
        """The rule is non-disruptive, so it also runs under DetectionOnly."""
        exchange = lab_server(mode="DetectionOnly").request("/ok.html", f"password={SECRET}")

        assert exchange.status == 200
        assert f"password={MASK}" in exchange.access_line


class TestNoExtraAuditEntries:
    def test_request_without_credential_argument_gets_no_audit_entry(self, server):
        exchange = server.request("/ok.html", "username=lab&page=2")

        assert exchange.status == 200
        assert exchange.audit_entry == ""
        assert "GET /ok.html?username=lab&page=2&" in exchange.access_line

    def test_post_with_password_only_in_body_gets_no_audit_entry(self, server):
        exchange = server.request("/ok.html", body=f"username=lab&password={SECRET}")

        assert exchange.status == 200
        assert exchange.audit_entry == ""
        assert SECRET not in exchange.access_line  # the body is never in access_log

    def test_argument_that_only_contains_a_credential_name(self, server):
        exchange = server.request("/ok.html", "old_password_hint=x&passwords=y")

        assert exchange.audit_entry == ""

    def test_credential_name_as_a_value_or_in_the_path(self, server):
        exchange = server.request("/password", "field=password")

        assert exchange.audit_entry == ""


class TestWithoutTheRule:
    """--no-credential-query-audit: the behaviour before the rule existed."""

    def test_200_is_written_to_access_log_in_cleartext(self, server_without_rule):
        exchange = server_without_rule.request("/ok.html", f"password={SECRET}")

        assert exchange.status == 200
        assert exchange.audit_entry == ""
        assert f"password={SECRET}" in exchange.access_line

    def test_relevant_status_is_still_masked(self, server_without_rule):
        """A blocked request (403 from a phase-2 rule) gets an audit entry anyway."""
        exchange = server_without_rule.request("/lab-blocked", f"password={SECRET}")

        assert exchange.status == 403
        assert exchange.audit_entry
        assert SECRET not in exchange.audit_entry
        assert f"password={MASK}" in exchange.access_line


class TestRejectedBeforePhase2:
    """Apache access control answers before ModSecurity's phase 2 runs, so
    only the phase-1 masking action (1000030) can cover these requests."""

    @pytest.mark.parametrize("fixture", ["server", "server_without_rule"])
    def test_403_from_require_is_masked_in_both_logs(self, request, fixture):
        exchange = request.getfixturevalue(fixture).request("/denied", f"password={SECRET}")

        assert exchange.status == 403
        assert exchange.audit_entry, "403 is a relevant status"
        assert SECRET not in exchange.audit_entry
        assert f"password={MASK}" in exchange.access_line
