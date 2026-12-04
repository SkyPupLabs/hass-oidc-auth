"""HTTP-level mobile browser links and fallback with the integration installed."""

import re
from dataclasses import replace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.auth_oidc.tools.device_grant import DeviceGrantError
from custom_components.auth_oidc.tools.helpers import STATE_COOKIE_NAME

from .integration import get_state_store
from .mocks.oidc_server import mock_oidc_responses
from .test_device_grant import grant
from .test_hass_oidc_client_integration import (
    MOBILE_CLIENT_ID,
    WEB_CLIENT_ID,
    create_redirect_uri,
    encode_redirect_uri,
    get_test_origin,
)
from .test_login_scenarios import PASSWORD_SCENARIO, setup_scenario


@pytest.fixture(autouse=True)
async def setup(hass):
    """Enable the new mode alongside local HA login."""
    with mock_oidc_responses():
        await setup_scenario(
            hass, replace(PASSWORD_SCENARIO, features={"mobile_device_grant": True})
        )
        yield


@pytest.mark.parametrize(
    ("ua", "target"),
    [("Home Assistant iOS iPhone", True), ("Home Assistant Android", False)],
)
async def test_mobile_browser_link_and_manual_code(
    hass, hass_client_no_auth, ua, target
):
    """Only user-facing grant data is rendered and the waiting WebView is preserved."""
    phone = await hass_client_no_auth()
    redirect = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(phone))
    with patch(
        "custom_components.auth_oidc.tools.oidc_client.OIDCClient.async_start_device_authorization",
        AsyncMock(return_value=grant()),
    ):
        response = await phone.get(
            "/auth/oidc/welcome?redirect_uri=" + encode_redirect_uri(redirect),
            headers={"User-Agent": ua},
        )
    html = await response.text()
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert 'id="device-browser-login"' in html
    assert 'href="https://issuer/verify?user_code=ABCD-EFGH"' in html
    button = re.search(r'<a id="device-browser-login".*?</a>', html, re.DOTALL)
    assert button is not None
    assert ('target="_blank"' in button.group()) == target
    assert "ABCD-EFGH" in html
    assert "server-only-secret" not in html
    assert "manual_device_login=true" in html
    state_id = response.cookies[STATE_COOKIE_NAME].value
    assert get_state_store(hass).get_data()[state_id]["device_code"] is None


@pytest.mark.parametrize("manual", [False, True])
async def test_original_flow_fallback(hass, hass_client_no_auth, manual):
    """The original code flow is reachable explicitly and after provider failure."""
    phone = await hass_client_no_auth()
    redirect = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(phone))
    suffix = "&manual_device_login=true" if manual else ""
    with patch(
        "custom_components.auth_oidc.tools.oidc_client.OIDCClient.async_start_device_authorization",
        AsyncMock(side_effect=DeviceGrantError("unauthorized_client")),
    ) as start:
        response = await phone.get(
            "/auth/oidc/welcome?redirect_uri=" + encode_redirect_uri(redirect) + suffix
        )
    html = await response.text()
    assert 'id="device-browser-login"' not in html
    assert "/auth/oidc/device" in html
    assert bool(
        get_state_store(hass).get_data()[response.cookies[STATE_COOKIE_NAME].value][
            "device_code"
        ]
    )
    assert start.await_count == (0 if manual else 1)


async def test_desktop_keeps_existing_flow(hass_client_no_auth):
    """The opt-in device grant never replaces browser Authorization Code + PKCE."""
    browser = await hass_client_no_auth()
    redirect = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(browser))
    with patch(
        "custom_components.auth_oidc.tools.oidc_client.OIDCClient.async_start_device_authorization",
        AsyncMock(),
    ) as start:
        response = await browser.get(
            "/auth/oidc/welcome?redirect_uri=" + encode_redirect_uri(redirect)
        )
    assert 'href="/auth/oidc/redirect"' in await response.text()
    start.assert_not_awaited()
