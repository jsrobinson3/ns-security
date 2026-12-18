"""Tests for WAF module functions."""

import re
from unittest.mock import MagicMock, patch

import pytest
from jinja2 import Template


class TestGetAllowlistedIps:
    """Tests for get_allowlisted_ips function."""

    def test_returns_empty_list_when_no_config(self, mock_file_ops):
        """Should return empty list when exclusions config doesn't exist."""
        from nssec.modules.waf import get_allowlisted_ips

        mock_file_ops["read"].return_value = None
        result = get_allowlisted_ips()
        assert result == []

    def test_returns_empty_list_when_no_ips(self, mock_file_ops):
        """Should return empty list when no IPs in config."""
        from nssec.modules.waf import get_allowlisted_ips

        mock_file_ops["read"].return_value = """
# Some config without allowlisted IPs
SecRule REQUEST_URI "@beginsWith /cfg/" "id:1000004"
"""
        result = get_allowlisted_ips()
        assert result == []

    def test_parses_single_ip(self, mock_file_ops):
        """Should parse a single allowlisted IP."""
        from nssec.modules.waf import get_allowlisted_ips

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
"""
        result = get_allowlisted_ips()
        assert result == ["192.168.1.100"]

    def test_parses_multiple_ips(self, mock_file_ops):
        """Should parse multiple allowlisted IPs."""
        from nssec.modules.waf import get_allowlisted_ips

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/8" "id:1000102,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatch 203.0.113.50" "id:1000103,phase:1,pass"
"""
        result = get_allowlisted_ips()
        assert result == ["192.168.1.100", "10.0.0.0/8", "203.0.113.50"]

    def test_parses_cidr_notation(self, mock_file_ops):
        """Should correctly parse CIDR notation IPs."""
        from nssec.modules.waf import get_allowlisted_ips

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/8" "id:1000101,phase:1,pass"
"""
        result = get_allowlisted_ips()
        assert result == ["10.0.0.0/8"]


class TestNormalizeIpmatchEntry:
    """Tests for normalize_ipmatch_entry.

    ModSecurity's @ipMatch operator fails to parse a full-host CIDR suffix
    ("/32" for IPv4, "/128" for IPv6) — SpiderLabs/ModSecurity#849 — so
    entries must be reduced to a bare address before being written into the
    exclusions config.
    """

    def test_strips_ipv4_host_mask(self):
        from nssec.modules.waf import normalize_ipmatch_entry

        assert normalize_ipmatch_entry("203.0.113.211/32") == "203.0.113.211"

    def test_strips_ipv6_host_mask(self):
        from nssec.modules.waf import normalize_ipmatch_entry

        assert normalize_ipmatch_entry("2001:db8::1/128") == "2001:db8::1"

    def test_leaves_cidr_ranges_untouched(self):
        from nssec.modules.waf import normalize_ipmatch_entry

        assert normalize_ipmatch_entry("10.0.0.0/8") == "10.0.0.0/8"

    def test_leaves_bare_ip_untouched(self):
        from nssec.modules.waf import normalize_ipmatch_entry

        assert normalize_ipmatch_entry("192.168.1.100") == "192.168.1.100"

    def test_passes_through_unparseable_input(self):
        from nssec.modules.waf import normalize_ipmatch_entry

        assert normalize_ipmatch_entry("not-an-ip/32") == "not-an-ip/32"


class TestAddAllowlistedIp:
    """Tests for add_allowlisted_ip function."""

    def test_adds_new_ip(self, mock_file_ops):
        """Should add a new IP to the allowlist."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = ""
        result = add_allowlisted_ip("192.168.1.100")

        assert result.success
        assert "192.168.1.100" in result.message
        mock_file_ops["write"].assert_called_once()

    def test_skips_duplicate_ip(self, mock_file_ops):
        """Should skip if IP already in allowlist."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
"""
        result = add_allowlisted_ip("192.168.1.100")

        assert result.skipped
        mock_file_ops["write"].assert_not_called()

    def test_creates_backup_before_write(self, mock_file_ops):
        """Should backup existing config before writing."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = ""
        mock_file_ops["exists"].return_value = True
        add_allowlisted_ip("192.168.1.100")

        mock_file_ops["backup"].assert_called_once()

    def test_returns_error_on_write_failure(self, mock_file_ops):
        """Should return error if write fails."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = ""
        mock_file_ops["write"].return_value = False
        result = add_allowlisted_ip("192.168.1.100")

        assert not result.success
        assert "Failed to write" in result.error

    def test_normalizes_full_host_cidr_before_storing(self, mock_file_ops):
        """A /32 entry must be stripped before it reaches the @ipMatch rule
        (ModSecurity fails to parse it — SpiderLabs/ModSecurity#849)."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = ""
        result = add_allowlisted_ip("203.0.113.211/32")

        assert result.success
        assert result.message == "Added 203.0.113.211 to allowlist"
        _, kwargs = mock_file_ops["render"].call_args
        assert kwargs["admin_ips"] == ["203.0.113.211"]

    def test_dedupes_against_previously_normalized_entry(self, mock_file_ops):
        """Re-adding the same host as "x.x.x.x/32" must match the bare
        address already on file instead of being treated as a new entry."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = (
            'SecRule REMOTE_ADDR "@ipMatch 203.0.113.211" "id:1000101,phase:1,pass"\n'
        )
        result = add_allowlisted_ip("203.0.113.211/32")

        assert result.skipped
        mock_file_ops["write"].assert_not_called()


class TestRemoveAllowlistedIp:
    """Tests for remove_allowlisted_ip function."""

    def test_removes_existing_ip(self, mock_file_ops):
        """Should remove an existing IP from allowlist."""
        from nssec.modules.waf import remove_allowlisted_ip

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatch 10.0.0.1" "id:1000102,phase:1,pass"
"""
        result = remove_allowlisted_ip("192.168.1.100")

        assert result.success
        assert "192.168.1.100" in result.message
        mock_file_ops["write"].assert_called_once()

    def test_skips_nonexistent_ip(self, mock_file_ops):
        """Should skip if IP not in allowlist."""
        from nssec.modules.waf import remove_allowlisted_ip

        mock_file_ops["read"].return_value = ""
        result = remove_allowlisted_ip("192.168.1.100")

        assert result.skipped
        mock_file_ops["write"].assert_not_called()

    def test_creates_backup_before_write(self, mock_file_ops):
        """Should backup existing config before writing."""
        from nssec.modules.waf import remove_allowlisted_ip

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
"""
        mock_file_ops["exists"].return_value = True
        remove_allowlisted_ip("192.168.1.100")

        mock_file_ops["backup"].assert_called_once()

    def test_returns_error_on_write_failure(self, mock_file_ops):
        """Should return error if write fails."""
        from nssec.modules.waf import remove_allowlisted_ip

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
"""
        mock_file_ops["write"].return_value = False
        result = remove_allowlisted_ip("192.168.1.100")

        assert not result.success
        assert "Failed to write" in result.error

    def test_normalizes_full_host_cidr_before_removing(self, mock_file_ops):
        """Removing "x.x.x.x/32" must match the bare address stored on file."""
        from nssec.modules.waf import remove_allowlisted_ip

        mock_file_ops["read"].return_value = (
            'SecRule REMOTE_ADDR "@ipMatch 203.0.113.211" "id:1000101,phase:1,pass"\n'
        )
        result = remove_allowlisted_ip("203.0.113.211/32")

        assert result.success
        assert "203.0.113.211" in result.message
        mock_file_ops["write"].assert_called_once()


class TestEvasiveConfTemplate:
    """Tests for the evasive.conf Jinja2 template."""

    def _render_template(self, profile="standard", **overrides):
        """Helper to render evasive template with profile defaults."""
        from nssec.modules.waf.config import EVASIVE_CONF_TEMPLATE, EVASIVE_PROFILES

        params = {
            "timestamp": "test",
            "profile": profile,
            "log_dir": "/var/log/apache2/mod_evasive",
            "log_file": "/var/log/apache2/mod_evasive.log",
            **EVASIVE_PROFILES[profile],
            **overrides,
        }
        return Template(EVASIVE_CONF_TEMPLATE).render(**params)

    def test_template_renders_with_required_directives(self):
        """Should render a valid evasive.conf with all key directives."""
        rendered = self._render_template()
        assert "DOSHashTableSize" in rendered
        assert "DOSPageCount" in rendered
        assert "DOSSiteCount" in rendered
        assert "DOSBlockingPeriod" in rendered
        assert "DOSWhitelist" in rendered
        assert "127.0.0.1" in rendered
        assert "/var/log/apache2/mod_evasive" in rendered

    def test_template_whitelists_rfc1918(self):
        """Should whitelist all RFC 1918 private ranges."""
        rendered = self._render_template()
        assert "10.*.*.*" in rendered
        assert "172.16.*.*" in rendered
        assert "172.31.*.*" in rendered
        assert "192.168.*.*" in rendered

    def test_standard_profile_has_high_thresholds(self):
        """Standard profile should have high thresholds for safety."""
        rendered = self._render_template("standard")
        assert "DOSPageCount            100" in rendered
        assert "DOSSiteCount            500" in rendered
        assert "DOSBlockingPeriod       10" in rendered

    def test_strict_profile_has_tuned_thresholds(self):
        """Strict profile should have tighter thresholds for NS traffic."""
        rendered = self._render_template("strict")
        assert "DOSPageCount            15" in rendered
        assert "DOSSiteCount            60" in rendered
        assert "DOSBlockingPeriod       60" in rendered

    def test_template_renders_dos_system_command(self):
        """Should render DOSSystemCommand for structured logging."""
        rendered = self._render_template()
        assert "DOSSystemCommand" in rendered
        assert "/var/log/apache2/mod_evasive.log" in rendered
        assert "action=blocked" in rendered
        assert "src_ip=%s" in rendered

    def test_template_includes_profile_name(self):
        """Should include the profile name in the config comment."""
        rendered = self._render_template("strict")
        assert "Profile: strict" in rendered


class TestSetupEvasiveConfig:
    """Tests for ModSecurityInstaller.setup_evasive_config."""

    def test_writes_evasive_config(self, mock_file_ops):
        """Should write evasive config with tuned thresholds."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.Path"):
            installer = ModSecurityInstaller(mode="On")
            result = installer.setup_evasive_config()

        assert result.success
        assert "evasive" in result.message.lower()
        mock_file_ops["write"].assert_called_once()

    def test_skips_when_evasive_disabled(self, mock_file_ops):
        """Should skip when install_evasive is False."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller(install_evasive=False)
        result = installer.setup_evasive_config()

        assert result.skipped
        mock_file_ops["write"].assert_not_called()

    def test_dry_run_does_not_write(self, mock_file_ops):
        """Should not write in dry run mode."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller(dry_run=True)
        result = installer.setup_evasive_config()

        assert result.success
        assert "Would write" in result.message
        mock_file_ops["write"].assert_not_called()

    def test_backs_up_existing_config(self, mock_file_ops):
        """Should backup existing evasive config before writing."""
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["exists"].return_value = True
        with patch("nssec.modules.waf.Path"):
            installer = ModSecurityInstaller(mode="On")
            installer.setup_evasive_config()

        mock_file_ops["backup"].assert_called()

    def test_returns_error_on_write_failure(self, mock_file_ops):
        """Should return error if write fails."""
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["write"].return_value = False
        installer = ModSecurityInstaller(mode="On")
        result = installer.setup_evasive_config()

        assert not result.success
        assert "Failed to write" in result.error

    def test_passes_log_file_to_render(self, mock_file_ops):
        """Should pass log_file parameter to render."""
        from nssec.modules.waf import ModSecurityInstaller
        from nssec.modules.waf.config import EVASIVE_LOG_FILE

        with patch("nssec.modules.waf.Path"):
            installer = ModSecurityInstaller(mode="On")
            installer.setup_evasive_config()

        render_call = mock_file_ops["render"].call_args
        assert EVASIVE_LOG_FILE in str(render_call)


class TestSetEvasiveState:
    """Tests for ModSecurityInstaller.set_evasive_state."""

    def test_enables_evasive_module(self, mock_file_ops):
        """Should run a2enmod evasive when enabling."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd", return_value=("", "", 0)
        ) as mock_run:
            mock_file_ops["exists"].return_value = False  # not currently enabled
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=True)

        assert result.success
        assert "Enabled" in result.message
        mock_run.assert_called_once_with(["a2enmod", "evasive"])

    def test_disables_evasive_module(self, mock_file_ops):
        """Should run a2dismod evasive when disabling."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd", return_value=("", "", 0)
        ) as mock_run:
            mock_file_ops["exists"].return_value = True  # currently enabled
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=False)

        assert result.success
        assert "Disabled" in result.message
        mock_run.assert_called_once_with(["a2dismod", "evasive"])

    def test_skips_if_already_enabled(self, mock_file_ops):
        """Should skip if evasive already enabled and requesting enable."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True):
            mock_file_ops["exists"].return_value = True  # already enabled
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=True)

        assert result.skipped
        assert "already enabled" in result.message

    def test_skips_if_already_disabled(self, mock_file_ops):
        """Should skip if evasive already disabled and requesting disable."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True):
            mock_file_ops["exists"].return_value = False  # already disabled
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=False)

        assert result.skipped
        assert "already disabled" in result.message

    def test_skips_if_not_installed(self, mock_file_ops):
        """Should skip if mod_evasive package not installed."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=False):
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=True)

        assert result.skipped
        assert "not installed" in result.message

    def test_dry_run_does_not_change_state(self, mock_file_ops):
        """Should not run commands in dry run mode."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd"
        ) as mock_run:
            mock_file_ops["exists"].return_value = False
            installer = ModSecurityInstaller(dry_run=True)
            result = installer.set_evasive_state(enable=True)

        assert result.success
        assert "Would enable" in result.message
        mock_run.assert_not_called()

    def test_returns_error_on_command_failure(self, mock_file_ops):
        """Should return error if a2enmod/a2dismod fails."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd", return_value=("", "error", 1)
        ):
            mock_file_ops["exists"].return_value = False
            installer = ModSecurityInstaller()
            result = installer.set_evasive_state(enable=True)

        assert not result.success
        assert "Failed to enable" in result.error


class TestSetModeEvasiveIntegration:
    """Tests for set_mode NOT toggling mod_evasive (decoupled)."""

    def test_enable_mode_does_not_toggle_evasive(self, mock_file_ops):
        """Switching to On mode should NOT enable mod_evasive."""
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["read"].return_value = "SecRuleEngine DetectionOnly\n"
        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd", return_value=("", "", 0)
        ) as mock_run:
            mock_file_ops["exists"].return_value = False
            installer = ModSecurityInstaller()
            result = installer.set_mode("On")

        assert result.success
        # Should NOT have called a2enmod/a2dismod evasive
        run_calls = [str(c) for c in mock_run.call_args_list]
        assert not any("evasive" in c for c in run_calls)

    def test_detect_mode_does_not_toggle_evasive(self, mock_file_ops):
        """Switching to DetectionOnly should NOT disable mod_evasive."""
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["read"].return_value = "SecRuleEngine On\n"
        with patch("nssec.modules.waf.package_installed", return_value=True), patch(
            "nssec.modules.waf.run_cmd", return_value=("", "", 0)
        ) as mock_run:
            mock_file_ops["exists"].return_value = True
            installer = ModSecurityInstaller()
            result = installer.set_mode("DetectionOnly")

        assert result.success
        run_calls = [str(c) for c in mock_run.call_args_list]
        assert not any("evasive" in c for c in run_calls)
        # Message should NOT mention mod_evasive
        assert "mod_evasive" not in result.message


class TestFetchNodepingProbeIps:
    """Tests for fetch_nodeping_probe_ips function."""

    def test_returns_ips_from_mtls_util(self):
        """Should delegate to mTLS fetch_nodeping_ips utility."""
        from nssec.modules.waf import fetch_nodeping_probe_ips

        with patch(
            "nssec.modules.mtls.utils.fetch_nodeping_ips",
            return_value=(["52.71.195.82", "3.21.118.250"], ""),
        ):
            ips, err = fetch_nodeping_probe_ips()

        assert ips == ["52.71.195.82", "3.21.118.250"]
        assert err == ""

    def test_returns_error_on_failure(self):
        """Should propagate error from mTLS utility."""
        from nssec.modules.waf import fetch_nodeping_probe_ips

        with patch(
            "nssec.modules.mtls.utils.fetch_nodeping_ips",
            return_value=([], "Failed to fetch NodePing IPs: connection error"),
        ):
            ips, err = fetch_nodeping_probe_ips()

        assert ips == []
        assert "Failed to fetch" in err


class TestInstallExclusionsWithNodeping:
    """Tests for install_exclusions with nodeping_ips parameter."""

    def test_passes_nodeping_ips_to_template(self, mock_file_ops):
        """Should pass nodeping_ips to the exclusions template."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller()
        nodeping = ["52.71.195.82", "3.21.118.250"]
        result = installer.install_exclusions(nodeping_ips=nodeping)

        assert result.success
        render_call = mock_file_ops["render"].call_args
        assert (
            render_call[1].get("nodeping_ips") == nodeping or nodeping in render_call[0]
            if render_call[0]
            else False
        )

    def test_defaults_to_empty_nodeping_list(self, mock_file_ops):
        """Should default to empty list when no nodeping_ips provided."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller()
        result = installer.install_exclusions()

        assert result.success
        render_call = mock_file_ops["render"].call_args
        # nodeping_ips should be an empty list
        assert (
            render_call[1].get("nodeping_ips") == [] or render_call.kwargs.get("nodeping_ips") == []
        )

    def test_passes_both_admin_and_nodeping_ips(self, mock_file_ops):
        """Should pass both admin_ips and nodeping_ips to template."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller()
        admin = ["192.168.1.100"]
        nodeping = ["52.71.195.82"]
        result = installer.install_exclusions(admin_ips=admin, nodeping_ips=nodeping)

        assert result.success
        render_call = mock_file_ops["render"].call_args
        assert render_call.kwargs.get("admin_ips") == admin
        assert render_call.kwargs.get("nodeping_ips") == nodeping


class TestNodepingExclusionsTemplate:
    """Tests for NS_EXCLUSIONS_TEMPLATE with NodePing IPs."""

    def test_renders_nodeping_section(self):
        """Should render NodePing IP rules in the exclusions template."""
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        rendered = render_exclusions(
            admin_ips=[],
            nodeping_ips=["52.71.195.82", "3.21.118.250"],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )
        assert "NodePing monitoring probe IPs" in rendered
        assert "52.71.195.82" in rendered
        assert "3.21.118.250" in rendered
        assert "id:1000201" in rendered
        assert "id:1000202" in rendered

    def test_omits_nodeping_section_when_empty(self):
        """Should not render NodePing section when list is empty."""
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        rendered = render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )
        assert "NodePing" not in rendered

    def test_nodeping_rule_ids_separate_from_admin(self):
        """NodePing rules should use 1000200+ range, admin uses 1000100+."""
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        rendered = render_exclusions(
            admin_ips=["192.168.1.100"],
            nodeping_ips=["52.71.195.82"],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )
        assert "id:1000101" in rendered  # admin IP
        assert "id:1000201" in rendered  # NodePing IP

    def test_nodeping_rules_bypass_crs(self):
        """NodePing rules should bypass all CRS rules."""
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        rendered = render_exclusions(
            admin_ips=[],
            nodeping_ips=["52.71.195.82"],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )
        # Find the NodePing rule section
        lines = rendered.split("\n")
        nodeping_rule_lines = [line for line in lines if "1000201" in line]
        assert len(nodeping_rule_lines) > 0
        assert "ruleRemoveByTag=OWASP_CRS" in rendered


class TestOAuth2TokenExclusion:
    """Tests for the /ns-api/oauth2/token 920180 exclusion in the template."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def test_scopes_rule_to_token_endpoint(self):
        """Exclusion should target the OAuth2 token endpoint only."""
        rendered = self._render()
        assert "@beginsWith /ns-api/oauth2/token" in rendered
        assert "id:1000012" in rendered

    def test_removes_only_920180(self):
        """Exclusion should drop only rule 920180, not the whole rule set."""
        rendered = self._render()
        assert "ctl:ruleRemoveById=920180" in rendered
        # This exclusion must not broadly disable CRS on the endpoint.
        lines = [line for line in rendered.split("\n") if "1000012" in line]
        assert lines
        block = rendered.split("id:1000012")[1].split("SecRule")[0]
        assert "ruleRemoveByTag=OWASP_CRS" not in block


class TestSanitiseArgExclusion:
    """Tests for the audit-log credential redaction rule (id:1000015)."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _block(self, rendered):
        # The action list only: from after the id up to the closing quote of
        # the SecAction directive.
        return rendered.split("id:1000015")[1].split('"')[0]

    def test_rule_present_as_unconditional_secaction(self):
        rendered = self._render()
        assert "id:1000015" in rendered
        # Unconditional SecAction, not a SecRule gated on a condition.
        preamble = rendered.split("id:1000015")[0]
        assert preamble.rstrip().endswith('SecAction \\\n    "')

    def test_masks_every_requested_argument_name(self):
        block = self._block(self._render())
        for name in (
            "password",
            "client_secret",
            "refresh_token",
            "access_token",
            "auth_code",
            "nsToken",
            "ns_t",
            "passcode",
        ):
            assert f"sanitiseArg:{name}" in block

    def test_action_list_is_one_well_formed_directive(self):
        """Every line but the last ends in a continuation; no blank lines."""
        rendered = self._render()
        start = rendered.rindex("SecAction", 0, rendered.index("id:1000015"))
        directive = rendered[start : rendered.index('passcode"', start) + len('passcode"')]
        lines = directive.splitlines()
        assert all(line.endswith("\\") for line in lines[:-1])
        assert lines[-1].strip() == 'sanitiseArg:passcode"'

    def test_runs_in_phase_2_per_reference_manual(self):
        assert "phase:2" in self._block(self._render())

    def test_is_non_blocking(self):
        block = self._block(self._render())
        assert "pass" in block
        assert "nolog" in block
        for disruptive in ("deny", "block", "drop", "redirect"):
            assert disruptive not in block

    def test_does_not_suppress_any_detection_rule(self):
        block = self._block(self._render())
        assert "ruleRemove" not in block
        assert "ctl:" not in block

    def test_not_miscounted_as_an_allowlisted_ip(self):
        from nssec.modules.waf.status import _parse_exclusions_meta

        _, _, admin_ips, nodeping_ips = _parse_exclusions_meta(self._render())
        assert admin_ips == 0
        assert nodeping_ips == 0


class TestCredentialQueryAudit:
    """The rule forcing an audit-log entry for a credential in the query string
    (id:1000029) and the phase-1 masking action (id:1000030).

    What they do to the logs is proven against a real Apache in tests/lab.
    """

    def _render(self, **toggles):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles={**EXCLUSION_TOGGLE_DEFAULTS, **toggles},
        )

    def _rule(self, rendered):
        start = rendered.rindex("SecRule ", 0, rendered.index('"id:1000029,'))
        return rendered[start : rendered.index("\n\n", start)]

    def _sanitised(self, rendered, rule_id):
        block = rendered.split(f"id:{rule_id},")[1].split('"')[0]
        return re.findall(r"sanitiseArg:(\w+)", block)

    def test_on_by_default(self):
        rendered = self._render()
        assert "# nssec-toggle: credential_query_audit=on" in rendered
        assert '"id:1000029,' in rendered

    def test_toggle_off_removes_only_the_audit_rule(self):
        rendered = self._render(credential_query_audit=False)
        assert "# nssec-toggle: credential_query_audit=off" in rendered
        assert '"id:1000029,' not in rendered
        assert '"id:1000015,' in rendered
        assert '"id:1000030,' in rendered

    def test_matches_query_string_argument_names_only(self):
        rule = self._rule(self._render())
        assert rule.startswith('SecRule ARGS_GET_NAMES "@rx ')
        variables = rule.split('"')[0]
        assert "ARGS_NAMES" not in variables.replace("ARGS_GET_NAMES", "")
        assert "ARGS_POST" not in variables
        assert "REQUEST_BODY" not in variables

    def test_never_blocks_or_logs_an_alert(self):
        actions = self._rule(self._render()).split('"id:1000029,')[1]
        assert "phase:1" in actions
        assert "pass" in actions
        assert "nolog" in actions
        assert "ctl:auditEngine=On" in actions
        for disruptive in ("deny", "drop", "block", "redirect", "status:", "ruleEngine"):
            assert disruptive not in actions

    def test_all_three_rules_use_the_one_argument_list(self):
        from nssec.modules.waf.config import CREDENTIAL_ARG_NAMES

        rendered = self._render()
        pattern = re.search(r'SecRule ARGS_GET_NAMES "@rx ([^"]+)"', rendered).group(1)
        assert pattern == "(?i)^(?:" + "|".join(CREDENTIAL_ARG_NAMES) + ")$"
        assert self._sanitised(rendered, 1000015) == CREDENTIAL_ARG_NAMES
        assert self._sanitised(rendered, 1000030) == CREDENTIAL_ARG_NAMES

    @pytest.mark.parametrize(
        "name, matches",
        [
            ("password", True),
            ("Password", True),
            ("ns_t", True),
            ("nsToken", True),
            ("passcode", True),
            ("old_password", False),
            ("passwordx", False),
            ("username", False),
        ],
    )
    def test_pattern_matches_whole_names_case_insensitively(self, name, matches):
        pattern = re.search(r'SecRule ARGS_GET_NAMES "@rx ([^"]+)"', self._render()).group(1)
        assert bool(re.search(pattern, name)) is matches

    def test_argument_names_are_safe_inside_the_regex(self):
        """Names go into the pattern unescaped, so they must be plain words."""
        from nssec.modules.waf.config import CREDENTIAL_ARG_NAMES

        assert all(re.fullmatch(r"\w+", name) for name in CREDENTIAL_ARG_NAMES)

    def test_phase_1_masking_is_an_unconditional_secaction(self):
        rendered = self._render()
        preamble = rendered.split("id:1000030")[0]
        assert preamble.rstrip().endswith('SecAction \\\n    "')
        block = rendered.split("id:1000030,")[1].split('"')[0]
        assert "phase:1" in block
        assert "pass" in block
        assert "nolog" in block

    def test_argument_list_change_changes_the_template_hash(self):
        from nssec.modules.waf import config

        before = config._exclusions_template_hash()
        with patch.object(config, "CREDENTIAL_ARG_NAMES", config.CREDENTIAL_ARG_NAMES + ["pin"]):
            assert config._exclusions_template_hash() != before


class TestLegacyMobileFalsePositiveExclusions:
    """Tests for the 942220 / 933150 exclusions covering legacy mobile clients."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _block(self, rendered, rule_id):
        """Return the directive body for a single exclusion rule."""
        return rendered.split(f"id:{rule_id}")[1].split("SecRule")[0]

    def test_pagination_limit_scoped_to_args_limit(self):
        """942220 should be dropped only for ARGS:limit, only under /ns-api/."""
        rendered = self._render()
        assert "id:1000013" in rendered
        block = self._block(rendered, "1000013")
        assert "ctl:ruleRemoveTargetById=942220;ARGS:limit" in block
        # Scoped to the API prefix, not global.
        preamble = rendered.split("id:1000013")[0].rsplit("SecRule", 1)[1]
        assert "@beginsWith /ns-api/" in preamble

    def test_pagination_limit_does_not_remove_whole_rule(self):
        """942220 must stay active for every other argument."""
        rendered = self._render()
        block = self._block(rendered, "1000013")
        assert "ruleRemoveById=942220" not in block
        assert "ruleRemoveByTag" not in block

    def test_config_key_scoped_to_request_filename(self):
        """933150 should be dropped only for REQUEST_FILENAME on config reads."""
        rendered = self._render()
        assert "id:1000014" in rendered
        block = self._block(rendered, "1000014")
        assert "ctl:ruleRemoveTargetById=933150;REQUEST_FILENAME" in block
        preamble = rendered.split("id:1000014")[0].rsplit("SecRule", 1)[1]
        assert "@beginsWith /ns-api/v2/configurations/" in preamble

    def test_config_key_does_not_remove_whole_rule(self):
        """933150 must still scan args and bodies under the config namespace."""
        rendered = self._render()
        block = self._block(rendered, "1000014")
        assert "ruleRemoveById=933150" not in block
        assert "ruleRemoveByTag" not in block

    def test_portal_uiconfigs_scoped_to_request_filename(self):
        """The portal UI config pages carry the same keys in their URLs."""
        rendered = self._render()
        block = self._block(rendered, "1000035")
        assert "ctl:ruleRemoveTargetById=933150;REQUEST_FILENAME" in block
        assert "ruleRemoveById" not in block
        assert "ruleRemoveByTag" not in block
        preamble = rendered.split("id:1000035")[0].rsplit("SecRule", 1)[1]
        assert "@beginsWith /portal/uiconfigs/" in preamble

    def test_portal_uiconfigs_save_exempts_only_the_key_field(self):
        """Saving posts the key as config_name; every other field stays scanned."""
        block = self._block(self._render(), "1000035")
        targets = re.findall(r"ctl:ruleRemoveTargetById=933150;(\S+?)(?:,\\|\"|$)", block)
        assert targets == ["REQUEST_FILENAME", "ARGS:data[Uiconfig][config_name]"]

    def test_exclusions_run_in_phase_1(self):
        """ctl exclusions must run before the phase:2 rules they disarm.

        Both 942220 and 933150 are phase:2 rules.  Registering the ctl in
        phase:1 guarantees it takes effect before they run, independently of
        whether this file is included before or after the CRS rules — within
        a single phase, execution order is load order, so a phase:2 ctl only
        works while the exclusions happen to load first.
        """
        rendered = self._render()
        for rule_id in ("1000013", "1000014", "1000035"):
            assert "phase:1" in self._block(rendered, rule_id)

    def test_exclusion_rule_ids_are_unique(self):
        """Every managed exclusion must have a distinct rule ID."""
        import re

        rendered = self._render()
        ids = re.findall(r"id:(\d{7})", rendered)
        assert len(ids) == len(set(ids)), f"duplicate exclusion IDs: {ids}"


class TestPortalSaveAndUploadExclusions:
    """Tests for the phone builder, MOH upload and voicemail exclusions."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _block(self, rendered, rule_id):
        """Return the directive body for a single exclusion rule."""
        return rendered.split(f"id:{rule_id}")[1].split("SecRule")[0]

    def _preamble(self, rendered, rule_id):
        """Return the SecRule condition that gates a single exclusion rule."""
        return rendered.split(f"id:{rule_id}")[0].rsplit("SecRule", 1)[1]

    def test_phone_builder_scoped_to_config_fields(self):
        """942190/942550/932230 dropped only for devices and provData."""
        rendered = self._render()
        block = self._block(rendered, "1000019")
        for rule in ("942190", "942550", "932230"):
            for arg in ("devices", "provData"):
                assert f"ctl:ruleRemoveTargetById={rule};ARGS:{arg}" in block
        assert "@beginsWith /portal/builder/saveConfig/" in self._preamble(rendered, "1000019")

    def test_phone_builder_does_not_remove_whole_rules(self):
        """The three rules must stay active for every other argument."""
        block = self._block(self._render(), "1000019")
        assert "ruleRemoveById" not in block
        assert "ruleRemoveByTag" not in block

    def test_moh_upload_removes_only_unmatched_boundary(self):
        """Only 200004 is removed for MOH uploads; strict validation stays."""
        rendered = self._render()
        block = self._block(rendered, "1000020")
        assert "ctl:ruleRemoveById=200004" in block
        assert "200003" not in block
        assert "ruleRemoveByTag" not in block
        assert "@beginsWith /portal/music/add/" in self._preamble(rendered, "1000020")

    def test_voicemail_scoped_to_greeting_list(self):
        """932370 dropped only for the serialized greeting list field."""
        rendered = self._render()
        block = self._block(rendered, "1000021")
        assert "ctl:ruleRemoveTargetById=932370;ARGS:data[User][vmail_greeting_files]" in block
        assert "ruleRemoveById" not in block
        assert "ruleRemoveByTag" not in block
        assert "@beginsWith /portal/users/edit/voicemail/" in self._preamble(rendered, "1000021")

    def test_exclusions_run_in_phase_1(self):
        """200004 and the CRS rules all run in phase 2, so the ctl must be phase 1."""
        rendered = self._render()
        for rule_id in ("1000019", "1000020", "1000021"):
            assert "phase:1" in self._block(rendered, rule_id)

    def test_comments_do_not_spill_into_directives(self):
        """A comment line may only be followed by a comment or a new directive.

        The template is a plain (non-raw) string, so an escape sequence such as
        a backslash-r-n in a comment renders as a real line break and leaves a
        bare text line that Apache refuses to load.
        """
        lines = self._render().splitlines()
        stray = [
            nxt
            for line, nxt in zip(lines, lines[1:])
            if line.lstrip().startswith("#")
            and nxt.strip()
            and not nxt.lstrip().startswith(("#", "Sec"))
        ]
        assert not stray, f"stray lines after comments: {stray}"


class TestPhonenumberTodExclusion:
    """Tests for the phone number TOD routing 942100 exclusion pair."""

    PATH = "@beginsWith /portal/inventory/edit/phonenumber/"

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _rule(self, rendered, rule_id):
        """Return a rule's condition, actions and any chained links."""
        before, after = rendered.split(f"id:{rule_id},")
        return before.rsplit("SecRule", 1)[1] + after.split("\n\n")[0]

    def test_removal_drops_only_args_from_942100_on_this_path(self):
        rule = self._rule(self._render(), "1000027")
        assert self.PATH in rule
        assert "phase:2" in rule
        assert 'ctl:ruleRemoveTargetById=942100;ARGS"' in rule
        assert "ruleRemoveById" not in rule
        assert "ruleRemoveByTag" not in rule

    def test_replacement_rechecks_every_arg_except_tod(self):
        rule = self._rule(self._render(), "1000028")
        assert self.PATH in rule
        assert "phase:2" in rule
        assert 'SecRule ARGS|!ARGS:/^data\\[Phonenumber\\]\\[tod\\]\\[/ "@detectSQLi"' in rule

    def test_replacement_scores_like_942100(self):
        """Anomaly scoring, not a direct deny, with 942100's transforms."""
        rule = self._rule(self._render(), "1000028")
        assert "block," in rule
        assert "deny" not in rule
        assert "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls" in rule
        assert "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'" in rule
        assert "setvar:'tx.sql_injection_score=+%{tx.critical_anomaly_score}'" in rule

    def test_replacement_is_exempted_like_crs_rules(self):
        """The allowlists remove OWASP_CRS by tag; the replacement must carry it."""
        rule = self._rule(self._render(), "1000028")
        assert "tag:'OWASP_CRS'" in rule
        assert "tag:'attack-sqli'" in rule

    def test_no_regex_targets_in_ctl_directives(self):
        """ModSecurity v2 matches ctl:ruleRemoveTarget* targets as plain strings.

        A regex target loads without error and silently excludes nothing.
        """
        assert not re.search(r"ctl:ruleRemoveTarget\w+=[^;\s]+;\w+:/", self._render())


class TestQuotedBoundaryMultipart:
    """Tests for the quoted multipart boundary pair (200003 minus BQ)."""

    STRICT_FLAGS = (
        "MULTIPART_BOUNDARY_WHITESPACE",
        "MULTIPART_DATA_BEFORE",
        "MULTIPART_DATA_AFTER",
        "MULTIPART_HEADER_FOLDING",
        "MULTIPART_LF_LINE",
        "MULTIPART_MISSING_SEMICOLON",
        "MULTIPART_INVALID_QUOTING",
        "MULTIPART_INVALID_PART",
        "MULTIPART_INVALID_HEADER_FOLDING",
        "MULTIPART_FILE_LIMIT_EXCEEDED",
    )

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _rule(self, rendered, rule_id):
        """Return a rule's condition, actions and any chained links."""
        before, after = rendered.split(f"id:{rule_id},")
        return before.rsplit("SecRule", 1)[1] + after.split("\n\n")[0]

    def _header_pattern(self, rule):
        return re.search(r'REQUEST_HEADERS:Content-Type "@rx (.+?)" \\', rule).group(1)

    def test_removal_drops_only_200003_in_phase_1(self):
        rule = self._rule(self._render(), "1000032")
        assert "phase:1" in rule
        assert "ctl:ruleRemoveById=200003" in rule
        assert "200002" not in rule
        assert "200004" not in rule
        assert "ruleRemoveByTag" not in rule

    def test_both_rules_gate_on_the_same_quoted_boundary_header(self):
        rendered = self._render()
        removal = self._header_pattern(self._rule(rendered, "1000032"))
        replacement = self._header_pattern(self._rule(rendered, "1000033"))
        assert removal == replacement

    def test_header_pattern_matches_only_quoted_boundaries(self):
        pattern = self._header_pattern(self._rule(self._render(), "1000032"))
        # ModSecurity's (?i) prefix and PCRE escapes read the same in Python re.
        pattern = pattern.replace('\\"', '"')
        assert re.search(pattern, 'multipart/form-data; boundary="156b7102-b9f8"')
        assert re.search(pattern, 'Multipart/Form-Data; charset=utf-8; boundary = "x"')
        assert not re.search(pattern, "multipart/form-data; boundary=156b7102-b9f8")
        assert not re.search(pattern, 'application/json; boundary="x"')

    def test_replacement_denies_on_every_other_strict_flag(self):
        rule = self._rule(self._render(), "1000033")
        assert "phase:2" in rule
        assert "deny," in rule
        assert "status:400" in rule
        targets = re.search(r"SecRule ([A-Z_|\\\n]+) \"!@eq 0\"", rule).group(1)
        targets = set(targets.replace("\\\n", "").split("|"))
        assert targets == set(self.STRICT_FLAGS)
        assert "MULTIPART_BOUNDARY_QUOTED" not in rule

    def test_no_rule_targets_removed_reqbody_processor_error(self):
        """ModSecurity 2.9.14 removed REQBODY_PROCESSOR_ERROR.

        A rule that targets it fails Apache's configtest on newer builds. A
        %{...} macro in a message is harmless (it expands to empty), so only
        non-comment uses outside a macro are flagged.
        """
        from nssec.modules.waf.config import (
            CRS_SETUP_OVERRIDES_TEMPLATE,
            MODSEC_CONF_TEMPLATE,
            NS_EXCLUSIONS_TEMPLATE,
        )

        # Raw templates, so blocks behind off-by-default toggles are scanned too.
        for text in (NS_EXCLUSIONS_TEMPLATE, CRS_SETUP_OVERRIDES_TEMPLATE, MODSEC_CONF_TEMPLATE):
            lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
            assert not re.search(r"(?<!%\{)REQBODY_PROCESSOR_ERROR", "\n".join(lines))


class TestTtsGreetingExclusion:
    """Tests for the text-to-speech greeting text RCE exclusion."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _rule(self, rendered, rule_id):
        """Return a rule's condition and actions."""
        before, after = rendered.split(f"id:{rule_id},")
        return before.rsplit("SecRule", 1)[1] + after.split("\n\n")[0]

    def test_scoped_to_tts_path(self):
        rule = self._rule(self._render(), "1000031")
        pattern = re.search(r'REQUEST_URI "@rx (.+?)" \\', rule).group(1)
        assert re.search(pattern, "/voice-services/tts")
        assert re.search(pattern, "/voice-services/tts?voice=x")
        assert not re.search(pattern, "/voice-services/tts-preview")
        assert "phase:1" in rule

    def test_removes_only_rce_from_the_text_argument(self):
        """XSS/LFI/SQLi still inspect the text; other arguments keep RCE coverage."""
        rule = self._rule(self._render(), "1000031")
        ctls = re.findall(r"ctl:\S+?(?=,\\|\"|$)", rule)
        assert ctls == ["ctl:ruleRemoveTargetByTag=attack-rce;ARGS:text"]
        assert "ruleRemoveById" not in rule


class TestTranscriptionCallbackExclusion:
    """Tests for the transcription callback body-inspection exclusion (1000036)."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _links(self):
        """Return the chain's links, one 'VARIABLE "operator"' string each."""
        rendered = self._render()
        before, after = rendered.split("id:1000036,")
        rule = before.rsplit("SecRule", 1)[1] + after.split("\n\n")[0]
        return re.findall(r'(\S+) "(@[^"]*)"', rule), rule

    def test_every_guard_is_a_chain_link(self):
        """All conditions must match; any that fails leaves the body inspected."""
        links, _ = self._links()
        assert links == [
            ("REQUEST_METHOD", "@streq POST"),
            ("REQUEST_FILENAME", "@streq /ns-api/"),
            ("REQUEST_HEADERS:Content-Type", r"@rx ^application/json\s*(?:;|$)"),
            ("&REQUEST_COOKIES", "@eq 0"),
            ("&ARGS_GET", "@eq 3"),
            ("&ARGS_GET:token", "@eq 1"),
            ("&ARGS_GET:object", "@eq 1"),
            ("ARGS_GET:object", "@streq voice"),
            ("&ARGS_GET:action", "@eq 1"),
            ("ARGS_GET:action", "@streq transcriptionCallback"),
        ]

    def test_only_turns_off_body_access_in_phase_1(self):
        links, rule = self._links()
        assert "phase:1" in rule
        assert rule.count("chain") == len(links) - 1
        assert re.findall(r"ctl:\S+?(?=,\\|\"|$)", rule) == ["ctl:requestBodyAccess=Off"]
        assert rule.rstrip().endswith('ctl:requestBodyAccess=Off"')

    def test_content_type_must_be_exactly_json(self):
        """A form-encoded body could override the query string in PHP's $_REQUEST."""
        links, _ = self._links()
        pattern = dict(links)["REQUEST_HEADERS:Content-Type"][len("@rx ") :]
        for value in ("application/json", "Application/JSON", "application/json; charset=utf-8"):
            assert re.search(pattern, value.lower()), value
        for value in (
            "application/x-www-form-urlencoded",
            "multipart/form-data; boundary=x",
            "application/json-patch+json",
            "application/jsonx",
            "application/json, multipart/form-data; boundary=x",
        ):
            assert not re.search(pattern, value.lower()), value


class TestPhpUploadProgressRules:
    """Tests for the PHP session upload-progress mitigation."""

    def _render(self, **kwargs):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=kwargs.get("admin_ips", []),
            nodeping_ips=kwargs.get("nodeping_ips", []),
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _block(self, rendered, rule_id):
        """Return the rule with id:<rule_id>, chained links included."""
        return rendered.split(f"id:{rule_id},")[1].split("\nSecRule ")[0]

    def test_blocks_field_name_in_args_and_files(self):
        block = self._block(self._render(), "1000025")
        preamble = self._render().split('"id:1000025,')[0].rsplit("SecRule", 1)[1]
        assert "ARGS_NAMES|FILES_NAMES" in preamble
        assert "php_session_upload_progress" in preamble
        assert "deny" in block

    def test_blocks_multipart_the_waf_did_not_parse(self):
        block = self._block(self._render(), "1000026")
        assert 'REQBODY_PROCESSOR "!@streq MULTIPART"' in block
        assert "deny" in block

    def test_enforced_regardless_of_engine_mode(self):
        rendered = self._render()
        for rule_id in ("1000025", "1000026"):
            assert "ctl:ruleEngine=On" in self._block(rendered, rule_id)

    def test_engine_forced_only_on_last_chain_link(self):
        """On a chain starter the ctl runs on every multipart request."""
        block = self._block(self._render(), "1000026")
        starter, last = block.rsplit("SecRule REQBODY_PROCESSOR", 1)
        assert "ctl:ruleEngine" not in starter
        assert "ctl:ruleEngine=On" in last

    def test_not_exempted_by_allowlists(self):
        """The allowlists remove by tag, so these must carry neither tag."""
        rendered = self._render(admin_ips=["192.0.2.10"], nodeping_ips=["198.51.100.5"])
        for rule_id in ("1000025", "1000026"):
            block = self._block(rendered, rule_id)
            assert "OWASP_CRS" not in block
            assert "nssec-abuse" not in block

    def test_rule_ids_are_unique(self):
        """ModSecurity refuses to load a config with a duplicated rule id."""
        import re

        rendered = self._render(admin_ips=["192.0.2.10"], nodeping_ips=["198.51.100.5"])
        ids = re.findall(r'"id:(\d+),', rendered)
        assert len(ids) == len(set(ids)), sorted(i for i in set(ids) if ids.count(i) > 1)


class TestInstallCrsV4UpdatesSetup:
    """Tests for install_crs_v4 updating crs-setup.conf when v4 already present."""

    def test_updates_crs_setup_when_v4_present(self, mock_file_ops):
        """Should update crs-setup.conf even when CRS v4 is already installed."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller()
        pf = MagicMock()
        pf.crs_installed = True
        pf.crs_version = "4.8.0"
        pf.crs_path = "/etc/modsecurity/crs"
        pf.can_proceed = True
        installer._preflight = pf

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.7"), patch(
            "nssec.modules.waf.version_gte", return_value=True
        ):
            result = installer.install_crs_v4()

        assert result.skipped
        assert "crs-setup.conf updated" in result.message
        # Should have called write_file for crs-setup.conf
        mock_file_ops["write"].assert_called_once()
        write_args = mock_file_ops["write"].call_args
        assert "crs-setup.conf" in write_args[0][0]

    def test_skips_setup_update_renders_template(self, mock_file_ops):
        """Should render the CRS_SETUP_OVERRIDES_TEMPLATE when updating."""
        from nssec.modules.waf import ModSecurityInstaller

        installer = ModSecurityInstaller()
        pf = MagicMock()
        pf.crs_installed = True
        pf.crs_version = "4.8.0"
        pf.crs_path = "/etc/modsecurity/crs"
        pf.can_proceed = True
        installer._preflight = pf

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.7"), patch(
            "nssec.modules.waf.version_gte", return_value=True
        ):
            installer.install_crs_v4()

        # render should have been called for crs-setup.conf
        mock_file_ops["render"].assert_called_once()


class TestPreflightCacheRefresh:
    """Tests for preflight cache being cleared after CRS download."""

    def test_clears_preflight_after_download(self, mock_file_ops):
        """Should clear _preflight cache after successful CRS download."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.run_cmd", return_value=("", "", 0)), patch(
            "nssec.modules.waf.Path"
        ):
            installer = ModSecurityInstaller()
            pf = MagicMock()
            pf.crs_installed = False
            pf.crs_version = None
            pf.crs_path = None
            pf.can_proceed = True
            installer._preflight = pf

            result = installer._download_crs_from_github()

        assert result.success
        assert installer._preflight is None

    def test_does_not_clear_preflight_on_download_failure(self, mock_file_ops):
        """Should not clear preflight cache if download fails."""
        from nssec.modules.waf import ModSecurityInstaller

        with patch("nssec.modules.waf.run_cmd", return_value=("", "error", 1)):
            installer = ModSecurityInstaller()
            pf = MagicMock()
            installer._preflight = pf

            result = installer._download_crs_from_github()

        assert not result.success
        assert installer._preflight is pf  # unchanged


class TestDisableIncompatibleCrsRules:
    """Tests for ModSecurityInstaller._disable_incompatible_crs_rules."""

    def test_disables_rules_on_old_modsec(self, tmp_path, mock_file_ops):
        """Should rename .conf to .conf.disabled when ModSec < 2.9.6."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf"
        rule_file.write_text("# rule content")

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.5"), patch(
            "nssec.modules.waf.version_gte", side_effect=lambda v, t: False
        ):
            installer = ModSecurityInstaller()
            disabled = installer._disable_incompatible_crs_rules(str(tmp_path))

        assert disabled == ["REQUEST-922-MULTIPART-ATTACK.conf"]
        assert (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf.disabled").exists()
        assert not rule_file.exists()

    def test_skips_on_new_modsec(self, tmp_path, mock_file_ops):
        """Should not disable rules when ModSec >= 2.9.6."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf"
        rule_file.write_text("# rule content")

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.6"), patch(
            "nssec.modules.waf.version_gte", side_effect=lambda v, t: True
        ):
            installer = ModSecurityInstaller()
            disabled = installer._disable_incompatible_crs_rules(str(tmp_path))

        assert disabled == []
        assert rule_file.exists()

    def test_skips_already_disabled(self, tmp_path, mock_file_ops):
        """Should not rename if .conf.disabled already exists."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        # Both files exist — should not touch them
        (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf").write_text("# rule")
        (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf.disabled").write_text("# disabled")

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.5"), patch(
            "nssec.modules.waf.version_gte", side_effect=lambda v, t: False
        ):
            installer = ModSecurityInstaller()
            disabled = installer._disable_incompatible_crs_rules(str(tmp_path))

        assert disabled == []

    def test_handles_missing_rule_file(self, tmp_path, mock_file_ops):
        """Should handle case where rule file doesn't exist."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        # No rule files created

        with patch("nssec.modules.waf.detect_modsec_version", return_value="2.9.5"), patch(
            "nssec.modules.waf.version_gte", side_effect=lambda v, t: False
        ):
            installer = ModSecurityInstaller()
            disabled = installer._disable_incompatible_crs_rules(str(tmp_path))

        assert disabled == []


class TestReenableCrsRules:
    """Tests for ModSecurityInstaller._reenable_crs_rules."""

    def test_reenables_disabled_rules(self, tmp_path, mock_file_ops):
        """Should rename .conf.disabled back to .conf."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        disabled_file = rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf.disabled"
        disabled_file.write_text("# rule content")

        installer = ModSecurityInstaller()
        reenabled = installer._reenable_crs_rules(str(tmp_path))

        assert reenabled == ["REQUEST-922-MULTIPART-ATTACK.conf"]
        assert (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf").exists()
        assert not disabled_file.exists()

    def test_skips_when_target_exists(self, tmp_path, mock_file_ops):
        """Should not rename if .conf already exists (avoid overwrite)."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf").write_text("# active")
        (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf.disabled").write_text("# old")

        installer = ModSecurityInstaller()
        reenabled = installer._reenable_crs_rules(str(tmp_path))

        assert reenabled == []

    def test_returns_empty_when_nothing_disabled(self, tmp_path, mock_file_ops):
        """Should return empty list when no disabled files found."""
        from nssec.modules.waf import ModSecurityInstaller

        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "REQUEST-922-MULTIPART-ATTACK.conf").write_text("# active")

        installer = ModSecurityInstaller()
        reenabled = installer._reenable_crs_rules(str(tmp_path))

        assert reenabled == []


class TestGetNodepingIps:
    """Tests for get_nodeping_ips (separate ID band from admin IPs)."""

    def test_parses_nodeping_band_only(self, mock_file_ops):
        from nssec.modules.waf import get_nodeping_ips

        mock_file_ops["read"].return_value = """
SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatch 5.6.7.8" "id:1000201,phase:1,pass"
SecRule REMOTE_ADDR "@ipMatch 9.10.11.12" "id:1000202,phase:1,pass"
"""
        assert get_nodeping_ips() == ["5.6.7.8", "9.10.11.12"]

    def test_does_not_pick_up_admin_ips(self, mock_file_ops):
        from nssec.modules.waf import get_nodeping_ips

        mock_file_ops["read"].return_value = (
            'SecRule REMOTE_ADDR "@ipMatch 192.168.1.100" "id:1000101,phase:1,pass"\n'
        )
        assert get_nodeping_ips() == []


class TestInstallExclusionsPreservesAllowlist:
    """Regression: update-exclusions must not drop the admin allowlist.

    The deployed conf is the only store for allowlisted IPs, so a caller that
    passes only nodeping_ips must carry the admin IPs forward, and vice versa.
    """

    DEPLOYED = (
        'SecRule REMOTE_ADDR "@ipMatch 198.51.100.128/26" "id:1000101,phase:1,pass"\n'
        'SecRule REMOTE_ADDR "@ipMatch 203.0.113.7" "id:1000102,phase:1,pass"\n'
        'SecRule REMOTE_ADDR "@ipMatch 5.6.7.8" "id:1000201,phase:1,pass"\n'
    )

    def test_update_exclusions_keeps_admin_allowlist(self, mock_file_ops):
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["read"].return_value = self.DEPLOYED
        result = ModSecurityInstaller().install_exclusions(nodeping_ips=["9.9.9.9"])

        assert result.success
        kwargs = mock_file_ops["render"].call_args.kwargs
        assert kwargs["admin_ips"] == ["198.51.100.128/26", "203.0.113.7"]
        assert kwargs["nodeping_ips"] == ["9.9.9.9"]

    def test_allowlist_render_keeps_nodeping(self, mock_file_ops):
        """add/remove paths that know only admin IPs must keep nodeping IPs."""
        from nssec.modules.waf import add_allowlisted_ip

        mock_file_ops["read"].return_value = self.DEPLOYED
        result = add_allowlisted_ip("198.51.100.4")

        assert result.success
        assert mock_file_ops["render"].call_args.kwargs["nodeping_ips"] == ["5.6.7.8"]

    def test_explicit_empty_admin_is_allowed(self, mock_file_ops):
        """Passing admin_ips=[] is a deliberate clear, not a parse failure."""
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["read"].return_value = self.DEPLOYED
        result = ModSecurityInstaller().install_exclusions(admin_ips=[], nodeping_ips=[])

        assert result.success
        assert mock_file_ops["render"].call_args.kwargs["admin_ips"] == []


class TestInstallExclusionsWipeGuard:
    """A malformed deployed file must abort, never silently regenerate to zero."""

    # Admin rule id is present, but the @ipMatch shape the parser needs is not,
    # so carry-forward reads back zero while the file clearly holds a rule.
    MALFORMED = 'SecRule ARGS "@rx x" "id:1000101,phase:1,pass"\n'

    def test_aborts_instead_of_wiping(self, mock_file_ops):
        from nssec.modules.waf import ModSecurityInstaller

        mock_file_ops["read"].return_value = self.MALFORMED
        result = ModSecurityInstaller().install_exclusions(nodeping_ips=["9.9.9.9"])

        assert not result.success
        assert "allowlist" in result.error
        mock_file_ops["write"].assert_not_called()


class TestPortalCookieNameExclusion:
    """Rule 1000034: portal preference cookies named after the user and domain."""

    def _render(self):
        from nssec.modules.waf import render_exclusions
        from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS

        return render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles=EXCLUSION_TOGGLE_DEFAULTS,
        )

    def _rule(self, rendered):
        start = rendered.rindex("SecRule ", 0, rendered.index('"id:1000034,'))
        return rendered[start : rendered.index("\n\n", start)]

    def _name_pattern(self, rule):
        return re.search(r'REQUEST_COOKIES_NAMES "@rx (.+?)" \\', rule).group(1)

    def test_matches_portal_preference_cookie_names(self):
        pattern = self._name_pattern(self._rule(self._render()))
        assert re.search(pattern, "NetsapiensPortal_1001exampledomain[locale]")
        assert re.search(pattern, "NetsapiensPortal_200acme-env[locale]")
        assert re.search(pattern, "NetsapiensPortal_1001@test.domain[locale]")

    def test_does_not_match_other_or_code_carrying_names(self):
        pattern = self._name_pattern(self._rule(self._render()))
        assert not re.search(pattern, "Other_1001exampledomain[locale]")
        assert not re.search(pattern, "xNetsapiensPortal_1001exampledomain[locale]")
        assert not re.search(pattern, "NetsapiensPortal_x[eval(1)]")
        assert not re.search(pattern, "NetsapiensPortal_x[locale]extra")
        assert not re.search(pattern, "NetsapiensPortal_process.exec(1)[locale]")

    def test_removes_only_cookie_names_from_934100(self):
        rule = self._rule(self._render())
        ctls = re.findall(r"ctl:\S+?(?=,\\|\"|$)", rule)
        assert ctls == ["ctl:ruleRemoveTargetById=934100;REQUEST_COOKIES_NAMES"]
        assert "ruleRemoveById" not in rule
        assert "ruleRemoveByTag" not in rule
        assert "phase:1" in rule

    def test_skipped_when_any_cookie_name_carries_call_syntax(self):
        """The removal sits on a chain link that needs zero names with ( ) { }."""
        rule = self._rule(self._render())
        head, link = rule.split("chain", 1)
        assert "ctl:" not in head
        guard = re.search(r'SecRule &REQUEST_COOKIES_NAMES:/(.+?)/ "@eq 0"', link).group(1)
        for name in ("eval(x)", "a.process.exec(1)", "function(){", "x}"):
            assert re.search(guard, name)
        for name in ("NetsapiensPortal_1001exampledomain[locale]", "_ga", "PHPSESSID"):
            assert not re.search(guard, name)
        assert "ctl:ruleRemoveTargetById=934100;REQUEST_COOKIES_NAMES" in link
