"""WAF configuration constants and Jinja2 templates."""

# Package names
MODSEC_PACKAGE = "libapache2-mod-security2"
CRS_APT_PACKAGE = "modsecurity-crs"
EVASIVE_PACKAGE = "libapache2-mod-evasive"
EVASIVE_CONF = "/etc/apache2/mods-available/evasive.conf"
EVASIVE_LOAD = "/etc/apache2/mods-enabled/evasive.load"
EVASIVE_LOG_DIR = "/var/log/apache2/mod_evasive"
EVASIVE_LOG_FILE = "/var/log/apache2/mod_evasive.log"

# mod_evasive threshold profiles
# "standard" — high thresholds, safe default that only catches extreme floods.
# "strict"   — tighter thresholds tuned for NetSapiens traffic patterns.
EVASIVE_PROFILES = {
    "standard": {
        "hash_table_size": 3097,
        "page_count": 100,
        "site_count": 500,
        "page_interval": 1,
        "site_interval": 1,
        "blocking_period": 10,
    },
    "strict": {
        "hash_table_size": 3097,
        "page_count": 15,
        "site_count": 60,
        "page_interval": 1,
        "site_interval": 1,
        "blocking_period": 60,
    },
}
EVASIVE_DEFAULT_PROFILE = "standard"

# CRS version pinning (used when apt ships v3.x)
PINNED_CRS_VERSION = "4.8.0"

# CRS rule files that require ModSecurity >= 2.9.6 (MULTIPART_PART_HEADERS).
# These are renamed to .conf.disabled on older ModSecurity versions.
CRS_RULES_REQUIRE_296 = [
    "REQUEST-922-MULTIPART-ATTACK.conf",
]
DIGITALWAVE_REPO_URL = "http://modsecurity.digitalwave.hu/ubuntu/"
DIGITALWAVE_KEY_URL = "https://modsecurity.digitalwave.hu/archive.key"
DIGITALWAVE_KEYRING = "/usr/share/keyrings/digitalwave-modsecurity.gpg"
DIGITALWAVE_LIST = "/etc/apt/sources.list.d/digitalwave-modsecurity.list"
CRS_GITHUB_DOWNLOAD = (
    f"https://github.com/coreruleset/coreruleset/archive/refs/tags/v{PINNED_CRS_VERSION}.tar.gz"
)

# File paths
MODSEC_CONF = "/etc/modsecurity/modsecurity.conf"
MODSEC_CONF_RECOMMENDED = "/etc/modsecurity/modsecurity.conf-recommended"
MODSEC_DIR = "/etc/modsecurity"
CRS_INSTALL_DIR = "/etc/modsecurity/crs"
SECURITY2_CONF = "/etc/apache2/mods-available/security2.conf"
SECURITY2_LOAD = "/etc/apache2/mods-enabled/security2.load"
NS_EXCLUSIONS_CONF = "/etc/modsecurity/netsapiens-exclusions.conf"
MODSEC_AUDIT_LOG = "/var/log/apache2/modsec_audit.log"
MODSEC_TMP_DIR = "/tmp/"
MODSEC_DATA_DIR = "/tmp/"

# CRS locations to check — nssec-managed path first so v4 is preferred
# over the apt v3 package when both exist.
CRS_SEARCH_PATHS = [
    "/etc/modsecurity/crs",
    "/usr/share/modsecurity-crs",
    "/etc/apache2/modsecurity-crs",
]

# Backup suffix for nssec-managed files
BACKUP_SUFFIX = ".bak.nssec"

# Exclusions template version — human-readable label for the template revision.
NS_EXCLUSIONS_VERSION = "21"

# Optional features of the exclusions file, with their defaults.  The deployed
# file records each one as a "# nssec-toggle: <name>=on|off" header line, so a
# re-render keeps whatever was chosen; a file without the line (older
# version) gets the default.
EXCLUSION_TOGGLE_DEFAULTS = {
    "block_harvest_ua": True,
    "credential_query_audit": True,
    "device_read_allowlist_only": False,
    "device_walk": True,
    "token_audit": False,
}

# Argument names whose values are credentials.  The one list behind both the
# masking rules (1000015 and 1000030, sanitiseArg) and the rule that forces an
# audit-log entry for a request carrying one of them in its query string
# (1000029), so they cannot drift apart.  ModSecurity compares sanitiseArg names
# case-insensitively, and 1000029 matches the same way.
CREDENTIAL_ARG_NAMES = [
    "password",
    "client_secret",
    "refresh_token",
    "access_token",
    "auth_code",
    "nsToken",
    "ns_t",
    "passcode",
]

# Abuse-protection limits (seconds unless noted).  Applies per client IP;
# allowlisted admin/NodePing IPs and localhost are exempt.
ABUSE_LIMITS = {
    # Device walking (v1 and v2 API): reading devices (which carry SIP credentials)
    # across many tenant domains is credential harvesting.
    "max_domains": 2,  # distinct domains before a short block...
    "domain_window": 300,  # ...within this window
    "max_reads": 60,  # device reads before a short block...
    "read_window": 60,  # ...within this window
    "block_period": 600,  # short block
    "repeat_window": 86400,  # a second offence within this window...
    "long_block_period": 86400,  # ...gets the long block
    # Slow walk: distinct domains within a long window.  Must stay well below
    # ~15: ModSecurity stores the whole per-IP domain list in one ~1KB DBM
    # record and silently stops saving it once the record is too large.
    "slow_max_domains": 10,
    "slow_window": 86400,
    # Harvesting user agent: ban the source IP from /ns-api/ for this long.
    "ua_ban_period": 86400,
}

# SBUS cluster peers (see nssec.core.cluster).  ModSecurity allowlist rules
# are numbered CLUSTER_RULE_ID_BASE + n over the sorted peer IPs, so they stay
# stable when the manifest is reordered; room for 999 addresses.
CLUSTER_RULE_ID_BASE = 1001000
CLUSTER_BLOCK_END = "# ---- end cluster peers ----"

# The admin and NodePing allowlists rendered into mod_evasive (see
# nssec.modules.waf.evasive).  DOSWhitelist takes wildcard octets rather than
# prefixes, so an entry only converts exactly on an octet boundary; a range
# that does not can be written out address by address up to this many.
EVASIVE_ALLOWLIST_BEGIN = "# ---- Allowlisted sources (same as the CRS exclusions) ----"
EVASIVE_ALLOWLIST_END = "# ---- end allowlisted sources ----"
EVASIVE_EXPAND_LIMIT = 256
EVASIVE_DEFAULT_EXPAND = False
RESTRICT_CLUSTER_BEGIN = "# BEGIN nssec cluster peers (managed by nssec waf cluster refresh)"
RESTRICT_CLUSTER_END = "# END nssec cluster peers"

# User agents of known bulk-harvesting tools (matched case-insensitively as a
# substring of User-Agent).
BLOCKED_USER_AGENTS = ["harvest/"]

# ---------------------------------------------------------------------------
# Jinja2 Templates
# ---------------------------------------------------------------------------

MODSEC_CONF_TEMPLATE = """\
# ModSecurity Configuration
# Managed by nssec — do not edit the SecRuleEngine line manually.
# Use 'nssec waf enable' to switch to blocking mode.
# Generated: {{ timestamp }}


# -- Rule engine initialization ----------------------------------------------

SecRuleEngine {{ mode }}


# -- Request body handling ---------------------------------------------------

SecRequestBodyAccess On

# Enable XML request body parser
SecRule REQUEST_HEADERS:Content-Type "(?:application(?:/soap\\+|/)|text/)xml" \\
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"

# Enable JSON request body parser
SecRule REQUEST_HEADERS:Content-Type "application/json" \\
     "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

# Body size limits — 25MB for NetSapiens (file uploads, recordings)
SecRequestBodyLimit 26214400
SecRequestBodyNoFilesLimit 26214400
SecRequestBodyInMemoryLimit 26214400

SecRequestBodyLimitAction Reject

# Verify request body was parsed correctly
SecRule REQBODY_ERROR "!@eq 0" \\
"id:'200002',phase:2,t:none,log,deny,status:400,\\
msg:'Failed to parse request body.',\\
logdata:'%{reqbody_error_msg}',severity:2"

# Strict multipart/form-data validation
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \\
"id:'200003',phase:2,t:none,log,deny,status:400, \\
msg:'Multipart request body failed strict validation: \\
PE %{REQBODY_PROCESSOR_ERROR}, \\
BQ %{MULTIPART_BOUNDARY_QUOTED}, \\
BW %{MULTIPART_BOUNDARY_WHITESPACE}, \\
DB %{MULTIPART_DATA_BEFORE}, \\
DA %{MULTIPART_DATA_AFTER}, \\
HF %{MULTIPART_HEADER_FOLDING}, \\
LF %{MULTIPART_LF_LINE}, \\
SM %{MULTIPART_MISSING_SEMICOLON}, \\
IQ %{MULTIPART_INVALID_QUOTING}, \\
IP %{MULTIPART_INVALID_PART}, \\
IH %{MULTIPART_INVALID_HEADER_FOLDING}, \\
FL %{MULTIPART_FILE_LIMIT_EXCEEDED}'"

# Detect possible unmatched boundary
SecRule MULTIPART_UNMATCHED_BOUNDARY "!@eq 0" \\
"id:'200004',phase:2,t:none,log,deny,\\
msg:'Multipart parser detected a possible unmatched boundary.'"

# PCRE tuning — avoid regex DoS
SecPcreMatchLimit 100000
SecPcreMatchLimitRecursion 100000

# Flag internal ModSecurity errors
SecRule TX:/^MSC_/ "!@streq 0" \\
        "id:'200005',phase:2,t:none,deny,\\
msg:'ModSecurity internal error flagged: %{MATCHED_VAR_NAME}'"


# -- Response body handling --------------------------------------------------

SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial


# -- Filesystem configuration ------------------------------------------------

SecTmpDir {{ tmp_dir }}
SecDataDir {{ data_dir }}


# -- Audit log configuration -------------------------------------------------

SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABDEFHIJZ
SecAuditLogType Serial
SecAuditLog {{ audit_log }}


# -- Miscellaneous -----------------------------------------------------------

SecArgumentSeparator &
SecCookieFormat 0
SecUnicodeMapFile unicode.mapping 20127
SecStatusEngine On
"""

SECURITY2_CONF_TEMPLATE = """\
# ModSecurity Apache Configuration
# Managed by nssec
# Generated: {{ timestamp }}
<IfModule security2_module>
    # Main ModSecurity config
    IncludeOptional /etc/modsecurity/modsecurity.conf

    # OWASP CRS setup
    IncludeOptional {{ crs_path }}/crs-setup.conf
    IncludeOptional {{ crs_path }}/plugins/*-config.conf
    IncludeOptional {{ crs_path }}/plugins/*-before.conf

    # NetSapiens-specific exclusions (MUST load before the CRS rules: the
    # exclusions are runtime ctl directives, which only suppress rules that
    # execute later in the transaction. Within a phase, execution order is
    # load order — loaded after the rules, the phase-1 exclusions such as
    # the localhost and admin-IP allowlists run after phase-1 CRS rules
    # like 920350/920180 have already fired.)
    IncludeOptional /etc/modsecurity/netsapiens-exclusions.conf

    # OWASP CRS rules
    IncludeOptional {{ crs_path }}/rules/*.conf
    IncludeOptional {{ crs_path }}/plugins/*-after.conf
</IfModule>
"""

NS_EXCLUSIONS_TEMPLATE = """\
# NetSapiens-specific ModSecurity Exclusions
# Managed by nssec
# Generated: {{ timestamp }}
# nssec-exclusions-version: {{ version }}
# nssec-exclusions-hash: {{ template_hash }}
{% for name, on in toggles.items() | sort -%}
# nssec-toggle: {{ name }}={{ 'on' if on else 'off' }}
{% endfor -%}#
# These rules prevent false positives on the NetSapiens management UI
# and API endpoints while keeping CRS protection active for everything else.
#
# Almost all exclusions are runtime ctl directives, which only suppress rules
# that execute later in the same transaction. This file must therefore be
# loaded BEFORE the CRS rules — otherwise the phase-1 exclusions (localhost and
# IP allowlists) run after phase-1 CRS rules have already fired. The one
# exception is the credential-masking rules (1000015, 1000029, 1000030): they
# act on logging, not on rule suppression, so their load order relative to the
# CRS rules is immaterial.

# ---- PHP session upload-progress RCE (php2shell) ----
# PHP's multipart parser runs its session upload-progress handler as soon as
# a form field named after session.upload_progress.name (default
# PHP_SESSION_UPLOAD_PROGRESS) appears, before any application code runs, and
# that handler is exploitable for remote code execution on unpatched builds.
# ModSecurity's phase 2 completes before Apache hands the request to PHP, so
# denying here keeps the body from ever reaching the vulnerable parser.
# NetSapiens never uses upload progress, so no legitimate request carries it.
#
# These deny regardless of the WAF engine mode (ctl:ruleEngine=On), and carry
# neither OWASP_CRS nor nssec-abuse, so the localhost and IP allowlists do
# not exempt them.
#
# 1000025: the field itself, as a form field or a file part (PHP compares
#          the raw name; matching case-insensitively only over-blocks).
# 1000026: a multipart body ModSecurity did not parse as multipart, which
#          would hide its field names from 1000025 while PHP still parses it.
#          Its ctl:ruleEngine=On sits on the last chain link: non-disruptive
#          actions run when their own link matches, so on the starter it
#          would enforce CRS on every multipart request under DetectionOnly.
SecRule ARGS_NAMES|FILES_NAMES "@rx (?i)php_session_upload_progress" \\
    "id:1000025,\\
     phase:2,\\
     t:none,\\
     deny,\\
     status:403,\\
     log,\\
     ctl:ruleEngine=On,\\
     msg:'nssec: PHP session upload-progress field blocked',\\
     logdata:'%{MATCHED_VAR_NAME}',\\
     tag:'nssec',\\
     tag:'nssec-php-upload-progress',\\
     severity:'CRITICAL'"

SecRule REQUEST_HEADERS:Content-Type "@rx (?i)multipart/form-data" \\
    "id:1000026,\\
     phase:2,\\
     t:none,\\
     deny,\\
     status:403,\\
     log,\\
     msg:'nssec: multipart body not inspected by the WAF',\\
     logdata:'processor=%{REQBODY_PROCESSOR}',\\
     tag:'nssec',\\
     tag:'nssec-php-upload-progress',\\
     severity:'CRITICAL',\\
     chain"
    SecRule REQBODY_PROCESSOR "!@streq MULTIPART" "t:none,ctl:ruleEngine=On"

# ---- Redact credential-bearing arguments from the audit log ----
# ModSecurity writes matched requests to the audit log verbatim, including
# query-string and body arguments. OAuth2 password-grant and portal-token
# requests carry secrets in named arguments; sanitiseArg replaces every byte of
# the named argument's value with an asterisk in the audit log (parts A/B/C/I).
# Masking is by argument NAME, so `password` is caught on every endpoint that
# uses it, not just the token endpoint. This is non-disruptive and never blocks.
#
# Scope note: ModSecurity 2.9 masks the arguments in place while it writes an
# audit-log entry, and Apache writes the access_log (%r) afterwards, so the
# access_log line is masked too -- but only for requests that get an audit-log
# entry (relevant status, a matched rule with auditlog, rule 1000029 below, or
# token audit on). A request with no audit-log entry still stores its query
# string in the access_log as sent; rule 1000029 exists so that a request
# carrying one of these arguments in its query string always has an entry.
# With that rule switched off, a guaranteed fix needs a LogFormat/SetEnvIf
# change in the vhost, outside nssec's control.
#
# `ctl:sanitiseArg` does not exist in ModSecurity 2.x (not in the ctl option
# list), so these are unconditional SecActions. sanitiseArg only marks the
# arguments that are already parsed when it runs, hence two of them:
# 1000015: phase 2, the documented pattern in the reference manual, when
#          query-string and body arguments are both parsed.
# 1000030: phase 1, when only the query string is parsed. A request Apache
#          rejects before phase 2 (a 401/403 from Require, 'nssec waf
#          restrict' or mod_evasive) never reaches 1000015, yet its status is
#          relevant, so without this its audit-log entry and access_log line
#          would keep a query-string credential in cleartext.
SecAction \\
    "id:1000015,\\
     phase:2,\\
     t:none,\\
     nolog,\\
     pass
{%- for name in credential_args %},\\
     sanitiseArg:{{ name }}
{%- endfor %}"

SecAction \\
    "id:1000030,\\
     phase:1,\\
     t:none,\\
     nolog,\\
     pass
{%- for name in credential_args %},\\
     sanitiseArg:{{ name }}
{%- endfor %}"
{% if toggles.credential_query_audit %}

# ---- Force an audit-log entry when the query string carries a credential ----
# Disabled with 'nssec waf update-exclusions --no-credential-query-audit'.
# The audit engine is RelevantOnly: a request that answers 200 (or 404) gets
# no audit-log entry, so nothing masks its access_log line and a credential in
# the query string is stored (and shipped) in cleartext. This turns the audit
# engine on for any request, on any endpoint, whose QUERY STRING has an
# argument named in the 1000015 list, so the masking above always applies to
# it. Non-disruptive: pass, nolog, never blocks or alters the response. The
# cost is one audit-log entry per such request.
#
# ARGS_GET_NAMES only: body arguments never reach the access_log, and matching
# them would write an audit-log entry for every login. The query string is
# parsed before phase 1, so ARGS_GET_NAMES is populated here, and phase 1 runs
# even for a request Apache rejects before phase 2. The names are matched
# case-insensitively because sanitiseArg compares them that way.
SecRule ARGS_GET_NAMES "@rx (?i)^(?:{{ credential_args | join('|') }})$" \\
    "id:1000029,\\
     phase:1,\\
     t:none,\\
     pass,\\
     nolog,\\
     ctl:auditEngine=On"
{% endif %}

# ---- Admin UI form submissions and third-party tracking cookies ----
# Cookies from admin UI sessions trigger SQL injection false positives (942100,
# 942200).  Reddit (_rdt_*), Google (_ga, _gid), Facebook (_fbp) etc. use
# delimiters that match shell patterns like ~N (directory stack), triggering
# RCE false positives (932270).  High-entropy CDN tokens — notably Cloudflare's
# cf_clearance / __cf_bm — contain random substrings that match OS file
# extensions in the LFI phrase list (e.g. ".nsr"), triggering 930120.
#
# Cookies are opaque server/CDN-issued tokens, not user-supplied file paths or
# query values, so scanning them for these attack classes is all noise.  Scope
# the removals to REQUEST_COOKIES so request bodies and args stay protected.
#
# Uses runtime ctl:ruleRemoveTargetById so this works regardless of whether
# the exclusions file loads before or after the CRS rules (e.g. when the
# default Debian wildcard IncludeOptional /etc/modsecurity/*.conf picks up
# this file alphabetically before the CRS rules are loaded).
SecAction \
    "id:1000009,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES,\\
     ctl:ruleRemoveTargetById=942200;REQUEST_COOKIES,\\
     ctl:ruleRemoveTargetById=932270;REQUEST_COOKIES,\\
     ctl:ruleRemoveTargetById=930120;REQUEST_COOKIES"

# ---- NS API endpoints use base64 in query strings ----
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000001,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:filter"

# ---- Admin UI session handling ----
SecRule REQUEST_URI "@beginsWith /SiPbx/" \\
    "id:1000002,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=921180"

# ---- QoS proxy (NqsProxy) ----
SecRule REQUEST_URI "@beginsWith /NqsProxy/" \\
    "id:1000003,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=920420"

# ---- Phone provisioning config files (.cfg, .xml) ----
# Phones fetch config files from /cfg/ - this is expected NDP behavior.
# 920440: blocks .cfg extension by policy
# 951xxx: SQL leakage response rules hit PCRE limits on directory contact data
# Disable response body scanning for /cfg/ to avoid PCRE overhead on config responses.
SecRule REQUEST_URI "@beginsWith /cfg/" \\
    "id:1000004,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=920440,\\
     ctl:responseBodyAccess=Off"

# ---- Firmware downloads ----
# Phones fetch firmware from /frm/ - binary files must not be scanned.
SecRule REQUEST_URI "@beginsWith /frm/" \\
    "id:1000007,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:responseBodyAccess=Off"

# ---- Portal login password false positives ----
# Passwords with shell metacharacters ($, ~, ^, |) trigger RCE rule 932270.
# Passwords built from a keyboard-walk of the shifted number row (!@#, @#$,
# ...) trigger libinjection SQLi rule 942100: @ is MySQL's user-variable
# sigil and # is its comment marker, so a handful of ordinary punctuation
# characters tokenize as a plausible SQL fragment. Neither rule is ever
# checking real SQL/shell behavior here - this argument only ever reaches a
# password hash comparison.
SecRule REQUEST_URI "@beginsWith /portal/login/login" \\
    "id:1000008,\\
     phase:2,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=932270;ARGS:data[Login][password],\\
     ctl:ruleRemoveTargetById=942100;ARGS:data[Login][password]"

# ---- Password-reset flow: same password false positives as login ----
# /portal/resets/... carries the same candidate password through several
# steps (set, confirm, validate) under several argument names. A user whose
# password trips 942100 on login (see above) cannot escape it by resetting
# to a new password either, since the new value goes through this same
# libinjection check on write - full lockout, not just a failed login.
# fieldValue is a generic name reused by other resets fields, so it is
# scoped to the one endpoint where it is known to carry the password
# (validateSecurePassword); the others are unambiguous by name.
SecRule REQUEST_URI "@beginsWith /portal/resets/" \\
    "id:1000022,\\
     phase:2,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942100;ARGS:data[reset][password],\\
     ctl:ruleRemoveTargetById=942100;ARGS:data[reset][confirm_password],\\
     ctl:ruleRemoveTargetById=942100;ARGS:resetPassword"

SecRule REQUEST_URI "@beginsWith /portal/resets/validateSecurePassword" \\
    "id:1000023,\\
     phase:2,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942100;ARGS:fieldValue"

# ---- Portal paths with domain names in URL segments ----
# NetSapiens portal URLs embed tenant domain names as path segments, e.g.:
#   /portal/stats/billable/example.com
#   /portal/users/mask/user@example.com
# Rule 920440 interprets the TLD (.com, .net, .org) as a restricted file
# extension.  These are not file downloads — suppress 920440 for all /portal/
# paths.
SecRule REQUEST_URI "@beginsWith /portal/" \\
    "id:1000010,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=920440"

# ---- Portal preference cookies named after the user and domain ----
# The portal keeps per-user preferences in cookies whose NAME embeds the user
# and domain:
#   NetsapiensPortal_<user><domain>[locale]
# Rule 934100 (Node.js injection) reads binding, constructor, env, global,
# main, process or require followed by "[" as a property access.  A domain
# whose name ends in one of those words (anything ending in "domain" ends in
# "main") therefore makes the cookie name match, scoring 5 points.  The browser
# sends the cookie with every request, so the user is blocked on the whole
# site, the sign-in page included, until the cookie is deleted.
#
# When such a cookie is present, stop 934100 reading cookie NAMES.  The removal
# is skipped if any cookie name contains ( ) { or }: injected code needs them
# and a preference cookie never has them, so a request cannot use a portal
# cookie as cover for a hostile one.  Cookie values, arguments and the request
# path keep full 934100 coverage, and every other rule still reads cookie
# names.
SecRule REQUEST_COOKIES_NAMES "@rx ^NetsapiensPortal_[A-Za-z0-9._@-]+\\[[A-Za-z0-9_]+\\]$" \\
    "id:1000034,\\
     phase:1,\\
     pass,\\
     nolog,\\
     chain"
    SecRule &REQUEST_COOKIES_NAMES:/[(){}]/ "@eq 0" \\
        "ctl:ruleRemoveTargetById=934100;REQUEST_COOKIES_NAMES"

# ---- Subscription webhook URLs (post-url / post_url) ----
# Event subscriptions take a webhook delivery URL that the API posts data
# back to, e.g.:
#   post-url=https://webhook.example.com:45222/onecloudhook?tenant_id=...
# libinjection (941100) and the other attack-xss rules routinely misclassify
# legitimate URLs — with their scheme, query string and separators — as XSS,
# scoring 5 anomaly points and blocking every subscription create/update.
# Two API generations, two spellings of the argument:
#   v2 REST   -> POST /ns-api/v2/subscriptions   arg "post-url"  (hyphen)
#   v1 legacy -> POST /ns-api/?object=event&action=create  arg "post_url" (underscore)
# The v1 dispatch endpoint is just /ns-api/, so it can't be scoped by path;
# instead we scope by the distinctive argument names, which only appear on
# subscription creates/updates.  Removing a target that isn't present in a
# request is a no-op, so listing both is safe for every /ns-api/ call.
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000011,\\
     phase:2,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetByTag=attack-xss;ARGS:post-url,\\
     ctl:ruleRemoveTargetByTag=attack-xss;ARGS:post_url"

# ---- OAuth2 token endpoint empty-body POSTs ----
# OAuth2 clients (e.g. client-credentials token refresh) routinely POST to the
# token endpoint with an empty body and omit the Content-Length header.  Rule
# 920180 flags any POST lacking both Content-Length and Transfer-Encoding,
# adding 3 anomaly points on every token request — harmless noise on its own,
# but it erodes the margin before the blocking threshold.  Scope the removal to
# the token endpoint so protocol enforcement stays active everywhere else.
SecRule REQUEST_URI "@beginsWith /ns-api/oauth2/token" \\
    "id:1000012,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=920180"

# ---- Pagination limit sentinel (legacy mobile clients) ----
# Older mobile clients request "everything" by sending the 32-bit signed
# integer maximum as the page size, e.g.:
#   GET /ns-api/?object=call&action=read&limit=2147483647
# Rule 942220 matches a fixed list of integer-overflow sentinels (2147483647,
# 4294967295, the 2.2250738585072011e-308 "magic number" crash, ...) against
# every argument.  In a pagination bound these are a client idiom, not an
# attack: the value is consumed as an integer row limit, never interpolated
# into SQL.  At CRITICAL severity it scores 5 anomaly points on its own, which
# equals the inbound blocking threshold, so every such request 403s.
#
# Drop only ARGS:limit from 942220.  The rule still inspects every other
# argument, and every other SQLi rule (libinjection 942100 included) still
# inspects ARGS:limit.
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000013,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942220;ARGS:limit"

# ---- Configuration keys named after PHP functions ----
# The v2 configuration API addresses each setting by key as a path segment:
#   GET /ns-api/v2/configurations/PORTAL_AGENT_SCREEN_POP_URL_NUMBER_FORMAT
# Rule 933150 matches high-risk PHP function names against REQUEST_FILENAME,
# and the key above ends in ...NUMBER_FORMAT, which case-insensitively contains
# the PHP builtin "number_format".  Any config key whose name happens to embed
# a function name (number_format, compact, extract, ...) hits this the same
# way, scoring 5 anomaly points and blocking a plain read of a setting.
#
# Drop only REQUEST_FILENAME from 933150, and only under the configurations
# namespace where keys become path segments.  Request bodies and arguments are
# still scanned for PHP injection here, and REQUEST_FILENAME is still scanned
# everywhere else.
SecRule REQUEST_URI "@beginsWith /ns-api/v2/configurations/" \\
    "id:1000014,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=933150;REQUEST_FILENAME"

# The portal's UI config pages put the same keys in their URLs, e.g.:
#   GET /portal/uiconfigs/index/details/PORTAL_AGENT_SCREEN_POP_URL_NUMBER_FORMAT
# and saving a setting also posts the key as a form field:
#   data[Uiconfig][config_name]=PORTAL_AGENT_SCREEN_POP_URL_NUMBER_FORMAT
# so 933150 is dropped from both, under /portal/uiconfigs/ only. The other
# form fields (description, config_value, notes, ...) are still scanned.
SecRule REQUEST_URI "@beginsWith /portal/uiconfigs/" \\
    "id:1000035,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=933150;REQUEST_FILENAME,\\
     ctl:ruleRemoveTargetById=933150;ARGS:data[Uiconfig][config_name]"

# ---- iNSight health checks ----
SecRule REQUEST_URI "@beginsWith /cfg/insight_healthcheck" \\
    "id:1000006,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS"

# ---- Localhost internal traffic ----
# NS services (NmsSBus, ns-api, cfg) communicate over localhost and must
# never be flagged or blocked. Rules 921110, 920180, 920350 false-positive
# on internal SIP/API calls.
SecRule REMOTE_ADDR "@ipMatch 127.0.0.1,::1" \\
    "id:1000005,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS,\\
     ctl:ruleRemoveByTag=nssec-abuse"

# ---- Poly/Polycom firmware downloads (literal /../ in the request path) ----
# Poly desk phones (VVX, Edge) build their firmware URL by combining the
# NDP config path with a relative firmware path, producing a literal
# /cfg/../frm/<file>.sip.ld - normal provisioning behavior for this vendor,
# not a traversal attempt. Trips the CRS path-traversal rules plus the
# missing-Content-Type/restricted-Content-Range header rules the same
# firmware GET also matches. Scoped to the exact vendor filename pattern
# rather than a blanket /frm/ or /cfg/ bypass.
SecRule REQUEST_URI "@rx ^/cfg/\\.\\./frm/.*\\.sip\\.ld$" \\
    "id:1000016,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS"

# ---- Recording API: orig_callid false-positives an RCE numeric-shell rule ----
# /ns-api/?object=recording&action=read carries a SIP Call-ID in orig_callid
# that can incidentally match CRS 932270's shell "~N" expression pattern
# (e.g. a leading +/- or a bare digit run - both legal in a Call-ID).
# Narrow removal of the one target on the one argument for this one object
# type, not a blanket API bypass.
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000017,\\
     phase:2,\\
     pass,\\
     nolog,\\
     chain"
    SecRule ARGS_GET:object "@streq recording" \\
        "t:none,\\
         ctl:ruleRemoveTargetById=932270;ARGS:orig_callid"

# ---- Recording API: calid false-positives the same RCE rule (play action) ----
# action=play carries the same SIP Call-ID as action=read above, just under
# a different argument name (calid instead of orig_callid) - same rule
# (932270), same "~-" shell-expression false match, different code path.
# Discovered 2026-09-28 after the read/orig_callid fix above shipped: this
# one kept blocking because it is a different argument, not a regression of
# that fix.
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000024,\\
     phase:2,\\
     pass,\\
     nolog,\\
     chain"
    SecRule ARGS_GET:object "@streq recording" \\
        "t:none,\\
         chain"
        SecRule ARGS_GET:action "@streq play" \\
            "t:none,\\
             ctl:ruleRemoveTargetById=932270;ARGS:calid"

# ---- Inbound SMS webhook: message body false-positives the RCE rules ----
# The SMS carrier delivers inbound texts as a JSON array POSTed to
# /ns-api/?object=sms&action=create, with the message body in
# array.array.message.text.  That body is free-form human prose, stored and
# displayed but never handed to a shell, and the CRS Unix command-injection
# rules (932235 and siblings) match ordinary words and punctuation in it -
# each hit drops a real customer text.  Remove only the attack-rce tag, only
# on the message-text argument, only for SMS creates; XSS/SQLi rules still
# inspect the body and every other argument keeps full RCE coverage.
SecRule REQUEST_URI "@beginsWith /ns-api/" \\
    "id:1000018,\\
     phase:2,\\
     pass,\\
     nolog,\\
     chain"
    SecRule ARGS_GET:object "@streq sms" \\
        "t:none,\\
         chain"
        SecRule ARGS_GET:action "@streq create" \\
            "t:none,\\
             ctl:ruleRemoveTargetByTag=attack-rce;ARGS:array.array.message.text"

# ---- Phone builder save (sidecar / line key configuration) ----
# "Save and Resync" in the portal phone builder posts the device's entire
# configuration as JSON in two form fields, e.g.:
#   POST /portal/builder/saveConfig/
#     devices=[{"template":[],"configuration":{"pc_name":"...","brand":"Yealink",...
#     provData={"mac":"...","model":"Yealink SIP-T54W","transport":"UDP",...
# Free-text key labels and the JSON quoting around them read as injection to
# the CRS regexes: 942190 (MSSQL) matches a label containing "User (" and the
# quote-bang sequence "!, and 932230 (Unix RCE) matches "=UDP" in transport
# settings.  Each is CRITICAL, so any one scores 5 and the save 403s, leaving
# the UI spinning.  942550 (JSON-in-SQL) does not match but exhausts the PCRE
# limit on every save of a large config, logging an execution error each time.
#
# Drop just those three rules from just those two fields on just this path.
# Every other SQLi and RCE rule still inspects devices and provData, and the
# three rules still inspect every other argument and every other path.
SecRule REQUEST_URI "@beginsWith /portal/builder/saveConfig/" \\
    "id:1000019,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942190;ARGS:devices,\\
     ctl:ruleRemoveTargetById=942190;ARGS:provData,\\
     ctl:ruleRemoveTargetById=942550;ARGS:devices,\\
     ctl:ruleRemoveTargetById=942550;ARGS:provData,\\
     ctl:ruleRemoveTargetById=932230;ARGS:devices,\\
     ctl:ruleRemoveTargetById=932230;ARGS:provData"

# ---- Music on hold uploads (binary audio in multipart) ----
# MOH files are uploaded as multipart/form-data:
#   POST /portal/music/add/domain@example/1
# Rule 200004 (modsecurity.conf) denies any body where the multipart parser
# reports a *possible* unmatched boundary.  The parser raises that flag
# whenever a line inside a part begins with "--" but is not the boundary, and
# raw PCM/WAV sample data contains such byte runs routinely, so the same
# audio file 403s on every attempt, from any client, on every core.
#
# Remove only 200004, only for MOH uploads.  200003 (strict multipart
# validation) still rejects malformed bodies here, and CRS still inspects the
# form fields and uploaded file names.
SecRule REQUEST_URI "@beginsWith /portal/music/add/" \\
    "id:1000020,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveById=200004"

# ---- Voicemail greeting list round-trip ----
# The voicemail settings form posts back the user's existing greetings as a
# PHP-serialized list that includes each greeting's transcript text, e.g.:
#   data[User][vmail_greeting_files]=a:8:{...s:322:"8 - Hello you have reached
#     ... call me at 555-0100.<CR><LF>Have a great Holiday.";s:212:"https://...
# Rule 932370 (Windows command injection) matches a line break followed by a
# Windows command name, and "at" -- the scheduler command -- starts countless
# sentences.  At CRITICAL it scores 5 alone, so any user whose transcript has a
# new line beginning "at ..." can no longer save voicemail settings or greetings.
#
# Drop only that field from 932370, only on the voicemail edit page.
SecRule REQUEST_URI "@beginsWith /portal/users/edit/voicemail/" \\
    "id:1000021,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=932370;ARGS:data[User][vmail_greeting_files]"

# ---- Phone number edit: time-of-day routing destinations ----
# /portal/inventory/edit/phonenumber/... posts each TOD slot's routing
# destinations as data[Phonenumber][tod][<timeframe>][<type>], where type is
# attendant, callqueue, pstn, user or voicemail. The portal fills these with
# "<name> (<extension>)" display strings, and when the name ends in a SQL
# function name -- "MCA Day (8030)", "Kim Char (204)" -- libinjection rule
# 942100 reads it as a function call, so saving TOD routing on that number is
# blocked outright.
#
# <timeframe> is * for the fallback slot or the name of a timeframe defined on
# the customer's domain ("Office Hours", "MCA Closed", ...), so the arguments
# cannot be listed by name. ModSecurity v2 compares ctl:ruleRemoveTarget*
# targets as plain strings -- a regex target there silently matches nothing --
# so instead:
#   1000027 drops every ARGS target from 942100 on this path, and
#   1000028 re-runs the same libinjection check (same transforms, scoring and
#           tags as CRS 4.8.0's 942100) on every argument except the TOD ones.
# 942100 itself still inspects cookies, headers and ARGS_NAMES here, and
# every other SQLi rule still inspects the TOD arguments.
SecRule REQUEST_URI "@beginsWith /portal/inventory/edit/phonenumber/" \\
    "id:1000027,\\
     phase:2,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetById=942100;ARGS"

SecRule REQUEST_URI "@beginsWith /portal/inventory/edit/phonenumber/" \\
    "id:1000028,\\
     phase:2,\\
     block,\\
     msg:'SQL Injection Attack Detected via libinjection',\\
     logdata:'Matched Data: %{TX.0} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',\\
     tag:'attack-sqli',\\
     tag:'paranoia-level/1',\\
     tag:'OWASP_CRS',\\
     severity:'CRITICAL',\\
     chain"
    SecRule ARGS|!ARGS:/^data\\[Phonenumber\\]\\[tod\\]\\[/ "@detectSQLi" \\
        "capture,\\
         t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls,\\
         multiMatch,\\
         setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',\\
         setvar:'tx.sql_injection_score=+%{tx.critical_anomaly_score}'"

# ---- Multipart uploads with a quoted boundary ----
# Some HTTP clients quote the multipart boundary parameter, e.g. .NET
# HttpClient's MultipartFormDataContent:
#   Content-Type: multipart/form-data; boundary="156b7102-b9f8-..."
# Quoting is legal (RFC 2046) and ModSecurity and PHP both strip the quotes,
# but strict multipart validation (200003, modsecurity.conf) counts it as a
# failure (flag BQ), so every upload from such a client gets a 400. It is
# not an IP problem: 200003 carries no tags, so the IP allowlists, which
# remove rules by tag, never exempt it.
#
#   1000032 removes 200003 for requests whose boundary is quoted, and
#   1000033 denies those same requests if any other multipart flag is
#           raised (the 200003 checks minus BQ).
# Parse errors -- including a body that actually puts the quotes in its
# boundary lines (--"boundary") -- are rejected by 200002 (REQBODY_ERROR), so
# 1000033 does not repeat them. It must not name REQBODY_PROCESSOR_ERROR (PE in
# 200003's message): ModSecurity 2.9.14 removed that variable, and a rule
# that targets it fails Apache's configtest.
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^multipart/form-data\\b.*;\\s*boundary\\s*=\\s*\\"" \\
    "id:1000032,\\
     phase:1,\\
     pass,\\
     nolog,\\
     t:none,\\
     ctl:ruleRemoveById=200003"

SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^multipart/form-data\\b.*;\\s*boundary\\s*=\\s*\\"" \\
    "id:1000033,\\
     phase:2,\\
     t:none,\\
     log,\\
     deny,\\
     status:400,\\
     tag:'nssec',\\
     tag:'nssec-multipart-quoted',\\
     severity:'CRITICAL',\\
     msg:'Multipart request body failed strict validation (quoted boundary): \\
BW %{MULTIPART_BOUNDARY_WHITESPACE}, \\
DB %{MULTIPART_DATA_BEFORE}, \\
DA %{MULTIPART_DATA_AFTER}, \\
HF %{MULTIPART_HEADER_FOLDING}, \\
LF %{MULTIPART_LF_LINE}, \\
SM %{MULTIPART_MISSING_SEMICOLON}, \\
IQ %{MULTIPART_INVALID_QUOTING}, \\
IP %{MULTIPART_INVALID_PART}, \\
IH %{MULTIPART_INVALID_HEADER_FOLDING}, \\
FL %{MULTIPART_FILE_LIMIT_EXCEEDED}',\\
     chain"
    SecRule MULTIPART_BOUNDARY_WHITESPACE|MULTIPART_DATA_BEFORE|\\
MULTIPART_DATA_AFTER|MULTIPART_HEADER_FOLDING|MULTIPART_LF_LINE|MULTIPART_MISSING_SEMICOLON|\\
MULTIPART_INVALID_QUOTING|MULTIPART_INVALID_PART|MULTIPART_INVALID_HEADER_FOLDING|\\
MULTIPART_FILE_LIMIT_EXCEEDED "!@eq 0" \\
        "t:none"

# ---- Text-to-speech greeting text (auto attendant prompts) ----
# The auto attendant editor sends greeting text to be synthesized as JSON:
#   POST /voice-services/tts
#     {"text":"Thank you for calling ... options.\\nFor sales, press 1.", ...}
# Greetings are prose, usually one prompt per line, and the CRS
# command-injection rules read a line break followed by a shell command name
# as an attack: 932380/932370 (Windows FOR, IF, AT, ...) and 932235 (Unix
# type, set, echo, find, time, date, ...). Each is CRITICAL, so one ordinary
# line such as "For sales, press 1." blocks generating the prompt.
#
# Remove only the attack-rce tag, only from ARGS:text, only on this path --
# the same approach as the SMS message body (1000018). XSS, LFI and SQLi
# rules still inspect the text, and every other argument keeps full RCE
# coverage.
SecRule REQUEST_URI "@rx ^/voice-services/tts(?:[/?]|$)" \\
    "id:1000031,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveTargetByTag=attack-rce;ARGS:text"

# ---- Transcription callback: long transcripts exceed SecArgumentsLimit ----
# Transcription services post a finished transcript back to ns-api as JSON:
#   POST /ns-api/?object=voice&action=transcriptionCallback&token=<signed JWT>
#   Content-Type: application/json
# ModSecurity 2.9.7 added SecArgumentsLimit, which defaults to 1000 arguments
# (query string and body together). A transcript of a call longer than about
# six minutes has more JSON fields than that, so the JSON parser stops part
# way ("client cancelled parse via callback return value"), REQBODY_ERROR is
# set and 200002 rejects the callback with a 400: the transcript is lost.
#
# Turn off body inspection for exactly this request and nothing else. Every
# link below must match; if any fails, the request is inspected as normal.
# Removing 200002 alone would not do: the parser would still stop at the
# limit, and the CRS rules would then false-positive on the transcript text
# (see the SMS and TTS notes above). The guards:
#   - POST to exactly /ns-api/, with a JSON body. PHP never turns a JSON body
#     into request parameters, but a form-encoded body can override the query
#     string in $_REQUEST, which would route an uninspected body elsewhere.
#   - No cookies, and exactly three query parameters: one each of object,
#     action and token. PHP strips leading spaces from parameter names, so
#     "?action=transcriptionCallback&%20action=user_create" is two names to
#     ModSecurity but one to PHP, which keeps the last; allowing no other
#     names closes that and every other duplicate-parameter variant.
#   - object=voice and action=transcriptionCallback.
# Phase 1, so it takes effect before the body is read.
SecRule REQUEST_METHOD "@streq POST" \\
    "id:1000036,\\
     phase:1,\\
     pass,\\
     nolog,\\
     t:none,\\
     chain"
    SecRule REQUEST_FILENAME "@streq /ns-api/" "t:none,chain"
    SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json\\s*(?:;|$)" \\
        "t:none,t:lowercase,chain"
    SecRule &REQUEST_COOKIES "@eq 0" "chain"
    SecRule &ARGS_GET "@eq 3" "chain"
    SecRule &ARGS_GET:token "@eq 1" "chain"
    SecRule &ARGS_GET:object "@eq 1" "chain"
    SecRule ARGS_GET:object "@streq voice" "t:none,chain"
    SecRule &ARGS_GET:action "@eq 1" "chain"
    SecRule ARGS_GET:action "@streq transcriptionCallback" \\
        "t:none,\\
         ctl:requestBodyAccess=Off"

{% if admin_ips %}
# ---- Allowlisted admin IPs (reduced WAF strictness) ----
{% for ip in admin_ips %}
SecRule REMOTE_ADDR "@ipMatch {{ ip }}" \\
    "id:{{ 1000100 + loop.index }},\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS,\\
     ctl:ruleRemoveByTag=nssec-abuse"
{% endfor %}
{% endif %}

{% if nodeping_ips %}
# ---- NodePing monitoring probe IPs ----
# Health check probes should bypass CRS to avoid false positives.
# Source: https://nodeping.com/content/txt/pinghosts.txt
{% for ip in nodeping_ips %}
SecRule REMOTE_ADDR "@ipMatch {{ ip }}" \\
    "id:{{ 1000200 + loop.index }},\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS,\\
     ctl:ruleRemoveByTag=nssec-abuse"
{% endfor %}
{% endif %}

{% if cluster_peers %}
# ---- SBUS cluster peers (reduced WAF strictness) ----
# Every cluster member delivers SBUS events to this server over HTTP; CRS
# must not score them and the abuse limits must not count them.
# Source: SBUS manifest {{ cluster_manifest_url }}, {{ cluster_host_count }} host(s), discovered {{ cluster_discovered_at }}.
# Manage with: nssec waf cluster show|refresh
{% for ip, host in cluster_peers %}
# {{ host }}
SecRule REMOTE_ADDR "@ipMatch {{ ip }}" \\
    "id:{{ cluster_rule_id_base + loop.index }},\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:ruleRemoveByTag=OWASP_CRS,\\
     ctl:ruleRemoveByTag=nssec-abuse"
{% endfor %}
{% endif %}

# ===========================================================================
# Abuse protection
# ===========================================================================
# Unlike everything above, these rules deny.  They follow the WAF engine
# mode: under DetectionOnly they only log (state is still tracked, so the
# log shows what would have been blocked); after 'nssec waf enable' they
# block.  Toggle with 'nssec waf update-exclusions --[no-]device-walk' and
# '--[no-]block-harvest-ua'.
#
# Per-IP state is kept in two persistent collections (SecDataDir):
#   RESOURCE "nssec_abuse_<ip>"   counters, block flags, 5-minute domain list
#   USER     "nssec_walk24_<ip>"  24-hour domain list
# CRS owns IP (keyed on IP + User-Agent hash, which a scraper could rotate)
# and GLOBAL, and never touches RESOURCE or USER.  Each collection is stored
# as a single ~1KB DBM record, so domains are stored as 8-hex-char hashes and
# no new domains are recorded while an IP is blocked; that keeps both
# records far below the size at which ModSecurity can no longer save them.
#
# Stateful rules carry tag nssec-abuse, which the localhost and IP allowlist
# rules above remove, so those sources are never counted or banned.
{% if toggles.device_walk or toggles.block_harvest_ua %}

SecRule REQUEST_FILENAME "@beginsWith /ns-api/" \\
    "id:1000320,\\
     phase:1,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     initcol:resource=nssec_abuse_%{REMOTE_ADDR}"
{% endif %}
{% if toggles.block_harvest_ua %}

# ---- Bulk-harvesting user agents ----
# A matching request is denied, and the source IP is banned from /ns-api/
# for {{ limits.ua_ban_period }}s so switching to an innocuous User-Agent does not help.
{% for ua in blocked_user_agents %}
SecRule REQUEST_HEADERS:User-Agent "@contains {{ ua }}" \\
    "id:{{ 1000300 + loop.index0 }},\\
     phase:1,\\
     pass,\\
     nolog,\\
     t:none,t:lowercase,\\
     setvar:tx.nssec_bad_ua=1"
{% endfor %}

SecRule TX:nssec_bad_ua "@eq 1" \\
    "id:1000330,\\
     phase:1,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     initcol:resource=nssec_abuse_%{REMOTE_ADDR},\\
     setvar:resource.ua_ban=1,\\
     expirevar:resource.ua_ban={{ limits.ua_ban_period }}"

SecRule TX:nssec_bad_ua "@eq 1" \\
    "id:1000331,\\
     phase:1,\\
     deny,\\
     status:403,\\
     log,\\
     msg:'nssec: blocked harvesting user agent',\\
     logdata:'%{REQUEST_HEADERS.User-Agent}',\\
     tag:'nssec',\\
     tag:'nssec-harvest-ua',\\
     severity:'CRITICAL'"

SecRule RESOURCE:ua_ban "@eq 1" \\
    "id:1000332,\\
     phase:1,\\
     deny,\\
     status:403,\\
     log,\\
     msg:'nssec: ns-api request denied, IP is banned for a harvesting user agent',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     tag:'nssec-harvest-ua',\\
     severity:'CRITICAL',\\
     chain"
    SecRule REQUEST_FILENAME "@beginsWith /ns-api/" "t:none"
{% endif %}
{% if toggles.device_walk or toggles.device_read_allowlist_only %}

# ---- Device walking (v1 and v2 API) ----
# Device records include SIP registration and provisioning passwords.  They
# are read with:
#   v1  GET/POST /ns-api/?object=device&action=read   (domain in domain=)
#   v2  GET /ns-api/v2/domains/{domain}/devices
#       GET /ns-api/v2/domains/{domain}/users/{user}/devices[/{device}]
#                                                     (domain in the path)
#       GET .../devices/count, .../devices/{device}/count and
#           /ns-api/v2/resellers/{reseller}/devices/count
# Counts are included: grabbing the count is the usual first step before
# pulling a domain's devices.
# A scraper walks tenant after tenant reading devices;
# legitimate users stay inside their own domain.  Per IP:
#   * more than {{ limits.max_domains }} distinct domains within {{ limits.domain_window }}s, or more than {{ limits.max_reads }}
#     device reads within {{ limits.read_window }}s: blocked for {{ limits.block_period }}s.  Tripping again within
#     {{ limits.repeat_window }}s of an earlier block: blocked for {{ limits.long_block_period }}s.
#   * more than {{ limits.slow_max_domains }} distinct domains within {{ limits.slow_window }}s (a slow walk that stays
#     under the short-window limit): blocked for {{ limits.long_block_period }}s.
# A read without a usable domain (no domain= on v1; "~" for the token's own
# domain or "*" for all domains on v2) counts as one extra domain, so it
# cannot be used to read outside the counted domains for free.
# A block only denies device reads.  Phase 2 so POSTed form bodies are
# inspected as well as query strings.
# Device reads are identified once here for both the allowlist-only rule and
# the walk limits.
SecRule REQUEST_FILENAME "@rx ^/ns-api/(?:index\\.php)?$" \\
    "id:1000340,\\
     phase:2,\\
     pass,\\
     nolog,\\
     t:none,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule ARGS:object "@streq device" \\
        "t:none,t:lowercase,\\
         chain"
        SecRule ARGS:action "@streq read" \\
            "t:none,t:lowercase,\\
             setvar:tx.nssec_device_read=1{% if toggles.device_walk %},\\
             initcol:user=nssec_walk24_%{REMOTE_ADDR}{% endif %}"

SecRule REQUEST_METHOD "@rx ^(?:GET|HEAD)$" \\
    "id:1000339,\\
     phase:2,\\
     pass,\\
     nolog,\\
     t:none,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule REQUEST_FILENAME "@rx ^/ns-api/v2/domains/([^/]+)/(?:users/[^/]+/)?devices(?:/[^/]+)?(?:/count)?/?$" \\
        "t:none,t:urlDecodeUni,t:lowercase,\\
         capture,\\
         setvar:tx.nssec_device_read=1,\\
         setvar:'tx.nssec_v2_domain=%{TX.1}'{% if toggles.device_walk %},\\
         initcol:user=nssec_walk24_%{REMOTE_ADDR}{% endif %}"

# Reseller-wide device count: no domain in the path, so it is recorded as a
# read without a usable domain.
SecRule REQUEST_METHOD "@rx ^(?:GET|HEAD)$" \\
    "id:1000335,\\
     phase:2,\\
     pass,\\
     nolog,\\
     t:none,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule REQUEST_FILENAME "@rx ^/ns-api/v2/resellers/[^/]+/devices/count/?$" \\
        "t:none,t:urlDecodeUni,t:lowercase,\\
         setvar:tx.nssec_device_read=1,\\
         setvar:tx.nssec_v2_domain=*{% if toggles.device_walk %},\\
         initcol:user=nssec_walk24_%{REMOTE_ADDR}{% endif %}"

{% endif %}
{% if toggles.device_read_allowlist_only %}

# ---- Bulk device reads (v1 and v2 API): allowlisted sources only ----
# Enabled with 'nssec waf update-exclusions --device-read-allowlist-only'.
# A domain-wide device list is denied unless it comes from localhost, an
# allowlisted admin IP, a NodePing probe or an SBUS cluster peer (all of
# which remove tag nssec-abuse above).  Reads of one device or of one user's
# devices are allowed; they still count toward the walk limits.  Bulk means:
#   v1  object=device&action=read with no real user= or device= value
#       (empty or wildcard values do not count as scoping the read)
#   v2  GET /ns-api/v2/domains/{domain}/devices or .../users/*/devices
# Device counts are never bulk reads (they return numbers only), but like
# every device read they still count toward the walk limits.
SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000336,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule &TX:nssec_v2_domain "@eq 0" \\
        "chain"
        SecRule ARGS:user|ARGS:device "@rx ^[A-Za-z0-9._@+-]+$" \\
            "t:none,\\
             setvar:tx.nssec_device_scoped=1"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000337,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule &TX:nssec_v2_domain "@eq 0" \\
        "chain"
        SecRule &TX:nssec_device_scoped "@eq 0" \\
            "setvar:tx.nssec_device_bulk=1"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000338,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule REQUEST_FILENAME "@rx ^/ns-api/v2/domains/[^/]+/(?:users/\\*/)?devices/?$" \\
        "t:none,t:urlDecodeUni,t:lowercase,\\
         setvar:tx.nssec_device_bulk=1"

SecRule TX:nssec_device_bulk "@eq 1" \\
    "id:1000360,\\
     phase:2,\\
     deny,\\
     status:403,\\
     log,\\
     msg:'nssec: bulk device read denied, source IP is not allowlisted',\\
     logdata:'domain=%{ARGS.domain}%{TX.nssec_v2_domain}',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL'"
{% endif %}
{% if toggles.device_walk %}

# Snapshot whether the IP was already blocked, so reads made during a block
# are neither recorded nor counted as new offences.
SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000341,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule RESOURCE:walk_block "@eq 1" \\
        "setvar:tx.nssec_was_blocked=1"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000342,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule &TX:nssec_was_blocked "@eq 0" \\
        "chain"
        SecRule ARGS:domain|TX:nssec_v2_domain "@rx ^[a-z0-9][a-z0-9._-]{0,252}$" \\
            "t:none,t:lowercase,\\
             setvar:tx.nssec_domain_ok=1"

# Record the domain (as a hash) in both windows.
SecRule TX:nssec_domain_ok "@eq 1" \\
    "id:1000343,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule ARGS:domain|TX:nssec_v2_domain "@rx ^([0-9a-f]{8})" \\
        "t:none,t:lowercase,t:sha1,t:hexEncode,\\
         capture,\\
         setvar:'resource.w_%{TX.1}=1',\\
         expirevar:'resource.w_%{TX.1}={{ limits.domain_window }}',\\
         setvar:'user.w_%{TX.1}=1',\\
         expirevar:'user.w_%{TX.1}={{ limits.slow_window }}'"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000344,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule &TX:nssec_was_blocked "@eq 0" \\
        "chain"
        SecRule &TX:nssec_domain_ok "@eq 0" \\
            "setvar:resource.w_none=1,\\
             expirevar:resource.w_none={{ limits.domain_window }},\\
             setvar:user.w_none=1,\\
             expirevar:user.w_none={{ limits.slow_window }}"

# Read counter: the fixed window starts on the first read only, so steady
# traffic cannot keep pushing the expiry out.
SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000345,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     chain"
    SecRule &RESOURCE:device_reads "@eq 0" \\
        "setvar:resource.device_reads=0,\\
         expirevar:resource.device_reads={{ limits.read_window }}"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000346,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     setvar:resource.device_reads=+1"

# ---- Offence detection (only for IPs not already blocked) ----
SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000347,\\
     phase:2,\\
     pass,\\
     log,\\
     msg:'nssec: device walking across %{MATCHED_VAR} domains in {{ limits.domain_window }}s',\\
     logdata:'domain=%{ARGS.domain}%{TX.nssec_v2_domain}',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL',\\
     chain"
    SecRule &TX:nssec_was_blocked "@eq 0" \\
        "chain"
        SecRule &RESOURCE:/^w_/ "@gt {{ limits.max_domains }}" \\
            "setvar:tx.nssec_walk_trip=1"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000348,\\
     phase:2,\\
     pass,\\
     log,\\
     msg:'nssec: device read rate exceeded (%{MATCHED_VAR} reads in {{ limits.read_window }}s)',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL',\\
     chain"
    SecRule &TX:nssec_was_blocked "@eq 0" \\
        "chain"
        SecRule RESOURCE:device_reads "@gt {{ limits.max_reads }}" \\
            "setvar:tx.nssec_walk_trip=1"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000349,\\
     phase:2,\\
     pass,\\
     log,\\
     msg:'nssec: slow device walk across %{MATCHED_VAR} domains in {{ limits.slow_window }}s',\\
     logdata:'domain=%{ARGS.domain}%{TX.nssec_v2_domain}',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL',\\
     chain"
    SecRule &TX:nssec_was_blocked "@eq 0" \\
        "chain"
        SecRule &USER:/^w_/ "@gt {{ limits.slow_max_domains }}" \\
            "setvar:tx.nssec_slow_trip=1"

# ---- Block and escalation ----
SecRule TX:nssec_walk_trip "@eq 1" \\
    "id:1000350,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     setvar:resource.walk_strikes=+1,\\
     expirevar:resource.walk_strikes={{ limits.repeat_window }},\\
     setvar:resource.walk_block=1,\\
     expirevar:resource.walk_block={{ limits.block_period }}"

SecRule TX:nssec_walk_trip "@eq 1" \\
    "id:1000351,\\
     phase:2,\\
     pass,\\
     log,\\
     msg:'nssec: repeat device-walk offender (%{MATCHED_VAR} strikes), blocked for {{ limits.long_block_period }}s',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL',\\
     chain"
    SecRule RESOURCE:walk_strikes "@gt 1" \\
        "expirevar:resource.walk_block={{ limits.long_block_period }}"

SecRule TX:nssec_slow_trip "@eq 1" \\
    "id:1000352,\\
     phase:2,\\
     pass,\\
     nolog,\\
     tag:'nssec-abuse',\\
     setvar:resource.walk_strikes=+1,\\
     expirevar:resource.walk_strikes={{ limits.repeat_window }},\\
     setvar:resource.walk_block=1,\\
     expirevar:resource.walk_block={{ limits.long_block_period }}"

SecRule TX:nssec_device_read "@eq 1" \\
    "id:1000353,\\
     phase:2,\\
     deny,\\
     status:403,\\
     log,\\
     msg:'nssec: device read denied, IP is blocked for device walking',\\
     tag:'nssec',\\
     tag:'nssec-abuse',\\
     severity:'CRITICAL',\\
     chain"
    SecRule RESOURCE:walk_block "@eq 1" "t:none"
{% endif %}
{% if toggles.token_audit %}

# ---- Token endpoint audit logging (verbose mode) ----
# Enabled with 'nssec waf update-exclusions --token-audit'.  Writes every
# token request to the audit log regardless of status.
# Credential values (password, client_secret, tokens) are masked by the
# sanitiseArg rule (1000015) in form and JSON bodies alike; usernames and
# every other field are logged as sent.
SecRule REQUEST_URI "@rx ^/ns-api/(?:oauth2/token|v2/tokens)" \\
    "id:1000400,\\
     phase:1,\\
     pass,\\
     nolog,\\
     ctl:auditEngine=On"
{% endif %}
"""

CRS_SETUP_OVERRIDES_TEMPLATE = """\
# OWASP CRS Setup Overrides for NetSapiens
# Managed by nssec
# Generated: {{ timestamp }}
#
# Copy of crs-setup.conf.example with NetSapiens-appropriate defaults.
# Paranoia level 1 is conservative — increase after tuning false positives.

SecAction \\
    "id:900000,\\
     phase:1,\\
     nolog,\\
     pass,\\
     t:none,\\
     setvar:tx.crs_setup_version=480,\\
     setvar:tx.paranoia_level={{ paranoia_level }},\\
     setvar:tx.blocking_paranoia_level={{ paranoia_level }},\\
     setvar:tx.detection_paranoia_level={{ paranoia_level }}"

# Anomaly scoring thresholds
SecAction \\
    "id:900110,\\
     phase:1,\\
     nolog,\\
     pass,\\
     t:none,\\
     setvar:tx.inbound_anomaly_score_threshold={{ inbound_threshold }},\\
     setvar:tx.outbound_anomaly_score_threshold={{ outbound_threshold }}"

# Allowed HTTP methods
SecAction \\
    "id:900200,\\
     phase:1,\\
     nolog,\\
     pass,\\
     t:none,\\
     setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"

# Allowed content types
SecAction \\
    "id:900220,\\
     phase:1,\\
     nolog,\\
     pass,\\
     t:none,\\
     setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |multipart/mixed| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json|'"
"""

# ---------------------------------------------------------------------------
# Admin-UI IP Restriction Constants
# ---------------------------------------------------------------------------

RESTRICT_MANAGED_MARKER = "# Managed by nssec"

# Single Apache config that restricts the admin UIs by IP. Living under
# /etc/apache2/conf.d/ (outside the NetSapiens package tree) means it survives
# NS package upgrades and is honored under PHP-FPM — unlike the legacy per-app
# .htaccess files this replaces. Matches the mTLS module's convention.
RESTRICT_CONF_PATH = "/etc/apache2/conf.d/nssec-restrict.conf"

# Admin-UI components whose URL paths get IP-restricted. The <LocationMatch>
# regex is built from the `segment` of each component that applies to the
# detected server type and is actually installed on disk. ns-api is
# intentionally excluded — it serves the REST API and must stay reachable.
RESTRICT_COMPONENTS = [
    {
        "name": "SiPbx Admin UI",
        "segment": "SiPbx",
        "directory": "/usr/local/NetSapiens/SiPbx/html/SiPbx",
        "server_types": ["core", "combo"],
    },
    {
        "name": "NDP",
        "segment": "ndp",
        "directory": "/usr/local/NetSapiens/ndp",
        "server_types": ["ndp", "combo"],
    },
    {
        "name": "LiCf Recording",
        "segment": "LiCf",
        "directory": "/usr/local/NetSapiens/LiCf/html/LiCf",
        "server_types": ["recording", "combo"],
    },
]

# Legacy per-directory .htaccess files written by older nssec versions. Retained
# only so migration can detect IPs to carry forward and clean up the files it
# previously created (those bearing RESTRICT_MANAGED_MARKER).
LEGACY_HTACCESS_PATHS = [
    "/usr/local/NetSapiens/SiPbx/html/SiPbx/.htaccess",
    "/usr/local/NetSapiens/SiPbx/html/ns-api/.htaccess",
    "/usr/local/NetSapiens/ndp/.htaccess",
    "/usr/local/NetSapiens/LiCf/html/LiCf/.htaccess",
]

RESTRICT_CONF_TEMPLATE = """\
{{ managed_marker }}
# Generated by nssec waf restrict — do not edit by hand.
# Restricts the NetSapiens admin UIs to the allowlisted IPs below.
# Manage with: nssec waf restrict add|remove|show|reapply
<LocationMatch "^/({{ segments }})/">
    <RequireAny>
{%- for ip in ips %}
        Require ip {{ ip }}
{%- endfor %}
{%- if cluster_peers %}
        {{ restrict_cluster_begin }}
{%- for ip, host in cluster_peers %}
        # {{ host }}
        Require ip {{ ip }}
{%- endfor %}
        {{ restrict_cluster_end }}
{%- endif %}
    </RequireAny>
</LocationMatch>
"""

# Cache file so restrictions survive NS package upgrades and can be re-applied.
RESTRICT_CACHE_PATH = "/etc/nssec/restrict-ips.json"

EVASIVE_CONF_TEMPLATE = """\
# mod_evasive Configuration
# Managed by nssec
# Generated: {{ timestamp }}
# Profile: {{ profile }}
# Expand-CIDR: {% if evasive_expand %}on{% else %}off{% endif %}
#
# HTTP flood / DDoS protection for Apache.
# WARNING: mod_evasive has no detection-only mode. When enabled it WILL
# return HTTP 403 to clients that exceed the thresholds below.
# Review your traffic with 'nssec waf status' and the Apache API Usage
# dashboard before switching to the strict profile.

<IfModule mod_evasive20.c>
    # Hash table size — prime number with headroom above expected unique IPs
    DOSHashTableSize        {{ hash_table_size }}

    # Max requests to the same page per interval before blocking
    DOSPageCount            {{ page_count }}

    # Max total requests from one IP per interval before blocking
    DOSSiteCount            {{ site_count }}

    # Sliding window intervals (seconds)
    DOSPageInterval         {{ page_interval }}
    DOSSiteInterval         {{ site_interval }}

    # How long (seconds) an IP is blocked once a threshold is hit
    DOSBlockingPeriod       {{ blocking_period }}

    # Log blocked IPs here (one file per IP)
    DOSLogDir               {{ log_dir }}

    # Log block events to a structured log file for Loki/Grafana ingestion
    DOSSystemCommand        "/bin/sh -c 'echo $(date -Is) action=blocked src_ip=%s >> {{ log_file }}'"

    # Whitelist RFC 1918 private ranges and loopback to avoid false positives
    # on internal NS service traffic and cluster communication
    DOSWhitelist            127.0.0.1
    DOSWhitelist            10.*.*.*
    DOSWhitelist            172.16.*.*
    DOSWhitelist            172.17.*.*
    DOSWhitelist            172.18.*.*
    DOSWhitelist            172.19.*.*
    DOSWhitelist            172.20.*.*
    DOSWhitelist            172.21.*.*
    DOSWhitelist            172.22.*.*
    DOSWhitelist            172.23.*.*
    DOSWhitelist            172.24.*.*
    DOSWhitelist            172.25.*.*
    DOSWhitelist            172.26.*.*
    DOSWhitelist            172.27.*.*
    DOSWhitelist            172.28.*.*
    DOSWhitelist            172.29.*.*
    DOSWhitelist            172.30.*.*
    DOSWhitelist            172.31.*.*
    DOSWhitelist            192.168.*.*
{%- if cluster_peers %}

    # ---- Cluster peers (SBUS manifest: {{ cluster_manifest_url }}, {{ cluster_host_count }} hosts, {{ cluster_discovered_at }}) ----
    # Cluster members deliver SBUS events to each other over public IPs; a
    # burst of events must not be mistaken for a flood (SBUS retries denied
    # deliveries, so a block keeps itself going).  Manage with:
    # nssec waf cluster show|refresh
{%- for ip, host in cluster_ipv4 %}
    # {{ host }}
    DOSWhitelist            {{ ip }}
{%- endfor %}
{%- if cluster_ipv6 %}
    # Not listed: {{ cluster_ipv6 | length }} IPv6 peer address(es) - DOSWhitelist is IPv4-only.
{%- endif %}
    {{ cluster_block_end }}
{%- endif %}
{%- if evasive_allowlist or evasive_skipped %}

    {{ evasive_allowlist_begin }}
    # The admin IPs and NodePing probes that the CRS exclusions already
    # allowlist. mod_evasive runs independently of ModSecurity, so without
    # these an allowlisted host still gets a 403 once it trips a threshold.
    # DOSWhitelist matches wildcard octets, not prefixes, so a range converts
    # only on an octet boundary (10.0.0.0/8 -> 10.*.*.*).
    # Manage with: nssec waf allowlist add|remove, nssec waf evasive enable
{%- for value, label in evasive_allowlist %}
    # {{ label }}
    DOSWhitelist            {{ value }}
{%- endfor %}
{%- if evasive_skipped %}
    #
    # Not whitelisted here:
{%- for entry, reason in evasive_skipped %}
    #   {{ entry }} - {{ reason }}
{%- endfor %}
{%- endif %}
    {{ evasive_allowlist_end }}
{%- endif %}
</IfModule>
"""


def _exclusions_template_hash() -> str:
    """Compute MD5 hash of NS_EXCLUSIONS_TEMPLATE source and the credential names.

    Any change to the template (new rules, modified rules, structural changes)
    or to CREDENTIAL_ARG_NAMES automatically produces a different hash.
    Deployed files embed this hash so 'waf status' can detect drift without
    manual version bumping.
    """
    import hashlib

    source = NS_EXCLUSIONS_TEMPLATE + "\n".join(CREDENTIAL_ARG_NAMES)
    return hashlib.md5(source.encode()).hexdigest()[:12]


NS_EXCLUSIONS_HASH = _exclusions_template_hash()
