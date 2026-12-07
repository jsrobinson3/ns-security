"""A real Apache + ModSecurity 2.9 instance for the lab tests.

Each lab server is a throwaway Apache started on a loopback port from a
private ServerRoot under pytest's tmp dir.  It loads the ModSecurity main
config and the NetSapiens exclusions exactly as nssec renders them (no CRS:
the lab is about nssec's own rules and the logs they produce).  Nothing under
/etc is read or written apart from ModSecurity's stock unicode.mapping.

The whole directory is skipped when Apache or mod_security2 2.9 is not
installed (see README.md).
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest

from nssec.modules.waf import render_exclusions
from nssec.modules.waf.cluster import ClusterPeers
from nssec.modules.waf.config import EXCLUSION_TOGGLE_DEFAULTS, MODSEC_CONF_TEMPLATE
from nssec.modules.waf.utils import render

MODULE_DIRS = ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules")
UNICODE_MAPPINGS = ("/etc/modsecurity/unicode.mapping", "/usr/share/modsecurity/unicode.mapping")
# Modules the lab config loads when they are shared objects (some builds
# compile them in, hence "if present").
MODULES = {
    "mpm_prefork_module": "mod_mpm_prefork.so",
    "authz_core_module": "mod_authz_core.so",
    "log_config_module": "mod_log_config.so",
    "unixd_module": "mod_unixd.so",
    "unique_id_module": "mod_unique_id.so",
    "security2_module": "mod_security2.so",
}
LOG_WAIT_SECONDS = 5.0

HTTPD_CONF = """\
ServerRoot "{root}"
ServerName lab.invalid
Listen 127.0.0.1:{port}
PidFile "{root}/httpd.pid"
{user}
{modules}
ErrorLog "{root}/logs/error_log"
LogLevel warn
# The same request-line field (%r) the stock "combined" format logs.
LogFormat "%h %l %u %t \\"%r\\" %>s %b" lab
CustomLog "{root}/logs/access_log" lab

DocumentRoot "{root}/htdocs"
<Directory "{root}/htdocs">
    Require all granted
</Directory>
# A path that answers 403, i.e. a status the audit engine finds relevant.
<Location "/denied">
    Require all denied
</Location>

Include "{root}/modsecurity.conf"
Include "{root}/netsapiens-exclusions.conf"
# Lab only: stands in for a CRS rule that blocks in phase 2, after the
# exclusions have run.
SecRule REQUEST_FILENAME "@streq /lab-blocked" "id:9000001,phase:2,deny,status:403,nolog"
"""


def _find_lab_tools() -> tuple[str, Path, Path] | None:
    """(apache binary, modules dir, unicode.mapping), or None if not installed."""
    binary = shutil.which("apache2") or shutil.which("httpd")
    modules = next((Path(d) for d in MODULE_DIRS if Path(d, "mod_security2.so").exists()), None)
    mapping = next((Path(p) for p in UNICODE_MAPPINGS if Path(p).exists()), None)
    if not (binary and modules and mapping):
        return None
    return binary, modules, mapping


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@dataclass
class Exchange:
    """One request: its status and the log lines it produced."""

    status: int
    body: bytes
    access_line: str
    audit_entry: str  # "" when the request got no audit-log entry


class LabServer:
    def __init__(self, root: Path, port: int, process: subprocess.Popen):
        self.root = root
        self.port = port
        self.process = process

    def stop(self) -> None:
        """Stop Apache and its workers (they share the process group)."""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(self.process.pid, sig)
            except ProcessLookupError:
                return
            try:
                self.process.wait(timeout=5)
                return
            except subprocess.TimeoutExpired:
                continue

    @property
    def error_log(self) -> str:
        path = self.root / "logs" / "error_log"
        return path.read_text(errors="replace") if path.exists() else ""

    def _read(self, name: str) -> str:
        path = self.root / "logs" / name
        return path.read_text(errors="replace") if path.exists() else ""

    def request(self, path: str, query: str = "", body: str | None = None) -> Exchange:
        """Send a GET (or a form POST when ``body`` is given) and collect its logs.

        A unique ``lab_id`` query argument ties the access_log line and the
        audit-log entry to this request.
        """
        lab_id = uuid.uuid4().hex
        query = f"{query}&lab_id={lab_id}" if query else f"lab_id={lab_id}"
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}?{query}",
            data=None if body is None else body.encode(),
            headers={
                "User-Agent": "nssec-lab",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status, payload = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, payload = error.code, error.read()

        # Apache logs after the response is sent; the audit-log entry (if
        # any) is written before the access_log line, so once the line is
        # there the audit log is complete for this request.
        deadline = time.monotonic() + LOG_WAIT_SECONDS
        access_line = ""
        while not access_line and time.monotonic() < deadline:
            lines = [ln for ln in self._read("access_log").splitlines() if lab_id in ln]
            access_line = lines[0] if lines else ""
            if not access_line:
                time.sleep(0.05)
        assert access_line, f"no access_log line for {path}?{query}"
        entries = [e for e in re.split(r"(?m)^--\w+-Z--$", self._read("audit.log")) if lab_id in e]
        return Exchange(status, payload, access_line, entries[0] if entries else "")


def _start(root: Path, mode: str, toggles: dict[str, bool]) -> LabServer:
    binary, modules_dir, mapping = _find_lab_tools()  # type: ignore[misc]
    for sub in ("htdocs", "logs", "tmp"):
        (root / sub).mkdir(parents=True)
    # The worker (www-data when the lab runs as root) writes ModSecurity's
    # temp and persistent-collection files here.
    (root / "tmp").chmod(0o777)
    (root / "htdocs" / "ok.html").write_text("ok\n")
    shutil.copy(mapping, root / "unicode.mapping")
    (root / "modsecurity.conf").write_text(
        render(
            MODSEC_CONF_TEMPLATE,
            mode=mode,
            tmp_dir=f"{root}/tmp",
            data_dir=f"{root}/tmp",
            audit_log=f"{root}/logs/audit.log",
        )
    )
    (root / "netsapiens-exclusions.conf").write_text(
        render_exclusions(
            admin_ips=[],
            nodeping_ips=[],
            toggles={**EXCLUSION_TOGGLE_DEFAULTS, **toggles},
            cluster=ClusterPeers(),
        )
    )
    compiled = subprocess.run([binary, "-l"], capture_output=True, text=True).stdout
    load_lines = [
        f'LoadModule {name} "{modules_dir / so}"'
        for name, so in MODULES.items()
        if (modules_dir / so).exists() and so[:-3] + ".c" not in compiled
    ]
    port = _free_port()
    (root / "httpd.conf").write_text(
        HTTPD_CONF.format(
            root=root,
            port=port,
            modules="\n".join(load_lines),
            user="User www-data\nGroup www-data" if os.geteuid() == 0 else "",
        )
    )
    startup_log = root / "logs" / "startup.log"
    with startup_log.open("w") as output:
        process = subprocess.Popen(
            [binary, "-f", str(root / "httpd.conf"), "-DFOREGROUND"],
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            env={"PATH": os.environ.get("PATH", ""), "LANG": "C"},
            start_new_session=True,
        )
    server = LabServer(root, port, process)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail(f"lab Apache did not start:\n{startup_log.read_text()}\n{server.error_log}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return server
        except OSError:
            time.sleep(0.1)
    server.stop()
    pytest.fail(f"lab Apache did not listen on port {port}:\n{server.error_log}")


@pytest.fixture(scope="module")
def lab_server(tmp_path_factory):
    """Factory: ``lab_server(mode="On", **toggles)`` starts one Apache per call."""
    if _find_lab_tools() is None:
        pytest.skip("lab needs apache2 and libapache2-mod-security2 (see tests/lab/README.md)")
    servers: list[LabServer] = []

    def start(mode: str = "On", **toggles: bool) -> LabServer:
        root = tmp_path_factory.mktemp("lab")
        # Apache drops to www-data: it must be able to traverse to its root.
        for parent in (root, *root.parents):
            if parent.stat().st_uid == os.geteuid():
                parent.chmod(parent.stat().st_mode | 0o011)
        server = _start(root, mode, toggles)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.stop()
