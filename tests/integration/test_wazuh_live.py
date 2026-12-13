"""Live check against a real Wazuh manager. Run with: pytest -q -m wazuh

Needs SYNTHLOG_WAZUH_URL plus WAZUH_API_USER and WAZUH_API_PASSWORD. Optional:
SYNTHLOG_WAZUH_CA (CA file) or SYNTHLOG_WAZUH_INSECURE=1. Excluded from the default run.
"""

from __future__ import annotations

import json
import os

import pytest
from typer.testing import CliRunner

from synthlog.cli.main import app

URL = os.environ.get("SYNTHLOG_WAZUH_URL")
CREDS = bool(os.environ.get("WAZUH_API_USER") and os.environ.get("WAZUH_API_PASSWORD"))

pytestmark = [
    pytest.mark.wazuh,
    pytest.mark.skipif(not (URL and CREDS), reason="SYNTHLOG_WAZUH_URL and API credentials unset"),
]


def _tls_flags() -> list[str]:
    if os.environ.get("SYNTHLOG_WAZUH_CA"):
        return ["--ca-cert", os.environ["SYNTHLOG_WAZUH_CA"]]
    return ["--insecure"] if os.environ.get("SYNTHLOG_WAZUH_INSECURE") == "1" else []


@pytest.mark.parametrize("profile", ["fortinet.fortigate.traffic", "fortinet.fortigate.utm_ips"])
def test_fortigate_profiles_decode_as_expected(profile):
    result = CliRunner().invoke(
        app, ["profile", "validate", profile, "--wazuh", URL, "--json", *_tls_flags()]
    )
    assert result.exit_code == 0, result.stdout
    wazuh = json.loads(result.stdout)["data"]["wazuh"]
    assert wazuh["passed"] and wazuh["decoder"] == "fortigate-firewall-v5"


def test_cisco_asa_profile_decodes_as_expected():
    result = CliRunner().invoke(
        app, ["profile", "validate", "cisco.asa.traffic", "--wazuh", URL, "--json", *_tls_flags()]
    )
    assert result.exit_code == 0, result.stdout


def test_doctor_reaches_manager():
    result = CliRunner().invoke(app, ["doctor", "--wazuh", URL, "--json", *_tls_flags()])
    assert result.exit_code == 0, result.stdout
