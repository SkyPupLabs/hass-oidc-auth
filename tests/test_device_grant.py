"""Device-grant security boundaries, polling lifecycle and mobile page handoff."""

from dataclasses import replace
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from custom_components.auth_oidc.endpoints.welcome import client_is_ios
from custom_components.auth_oidc.stores.device_grant import (
    MAX_DEVICE_GRANTS,
    DeviceGrantManager,
)
from custom_components.auth_oidc.stores.state_store import StateStore
from custom_components.auth_oidc.tools.device_grant import (
    DEVICE_GRANT,
    DeviceAuthorization,
    DeviceGrantError,
)
from custom_components.auth_oidc.tools.oidc_client import (
    OIDCClient,
    OIDCDiscoveryInvalid,
    OIDCUserinfoInvalid,
)

from .mocks.oidc_server import BASE_URL, MockOIDCServer, mock_oidc_responses
from .test_hass_oidc_client_unit import make_client

DOCUMENT = {
    "device_authorization_endpoint": "https://issuer/device",
    "token_endpoint": "https://issuer/token",
    "grant_types_supported": [DEVICE_GRANT],
}
RESPONSE = {
    "device_code": "server-only-secret",
    "user_code": "ABCD-EFGH",
    "verification_uri": "https://issuer/verify",
    "verification_uri_complete": "https://issuer/verify?user_code=ABCD-EFGH",
    "expires_in": 600,
    "interval": 5,
}
USER = {
    "sub": "subject",
    "username": "alice",
    "display_name": "Alice",
    "role": "system-users",
}


def grant(**changes):
    """A short-lived grant for lifecycle tests."""
    return replace(DeviceAuthorization(**RESPONSE), **changes)


async def test_start_grant_keeps_secret_server_side(hass):
    """Confidential clients send the secret only over the server connection."""
    client = make_client(hass, client_secret="client-secret")
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(
            client, "_device_request", AsyncMock(return_value=RESPONSE)
        ) as request,
    ):
        result = await client.async_start_device_authorization()
    assert result.user_code == "ABCD-EFGH"
    assert "server-only-secret" not in repr(result)
    assert request.call_args.args[1] == {
        "client_id": "test-client",
        "client_secret": "client-secret",
        "scope": "openid profile",
    }


@pytest.mark.parametrize(
    "updates",
    [
        {"device_code": ""},
        {"device_code": 1},
        {"user_code": ""},
        {"expires_in": True},
        {"expires_in": 0},
        {"interval": 0},
        {"interval": "5"},
        {"verification_uri": "javascript:alert(1)"},
        {"verification_uri": "http://issuer/verify"},
        {"verification_uri": "https://user:password@issuer/verify"},
        {"verification_uri": "https://issuer/verify#fragment"},
        {"verification_uri": "https://issuer/verify\n"},
        {"verification_uri_complete": "https://other/verify"},
    ],
)
async def test_reject_malformed_authorization(hass, updates):
    """Malformed provider values must not become browser links or polling secrets."""
    client = make_client(hass)
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(
            client, "_device_request", AsyncMock(return_value=RESPONSE | updates)
        ),
        pytest.raises(DeviceGrantError),
    ):
        await client.async_start_device_authorization()


async def test_optional_complete_uri_and_interval(hass):
    """RFC optional fields may be missing; provider lifetime is bounded."""
    client = make_client(hass)
    body = {
        key: value
        for key, value in RESPONSE.items()
        if key not in ("interval", "verification_uri_complete")
    }
    body["expires_in"] = 3600
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(client, "_device_request", AsyncMock(return_value=body)),
    ):
        result = await client.async_start_device_authorization()
    assert result.interval == 5
    assert result.verification_uri_complete is None
    assert result.expires_in == 900


@pytest.mark.parametrize(
    "document", [{}, DOCUMENT | {"grant_types_supported": ["authorization_code"]}]
)
async def test_unsupported_provider(hass, document):
    """Unsupported device grants fail so the welcome page can use the original flow."""
    client = make_client(hass)
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=document)
        ),
        pytest.raises(DeviceGrantError),
    ):
        await client.async_start_device_authorization()


async def test_discovery_failure(hass):
    """Discovery errors are safe fallback reasons."""
    client = make_client(hass)
    with (
        patch.object(
            client,
            "_fetch_discovery_document",
            AsyncMock(side_effect=OIDCDiscoveryInvalid()),
        ),
        pytest.raises(DeviceGrantError, match="discovery_failed"),
    ):
        await client.async_start_device_authorization()


@pytest.mark.parametrize(
    ("body", "status", "error"),
    [
        ({"ok": True}, 200, None),
        ([], 200, "invalid_response"),
        ({"error": "authorization_pending"}, 400, "authorization_pending"),
        ({"error": "slow_down"}, 400, "slow_down"),
        ({"error": "secret provider body"}, 400, "provider_error"),
        ({"error": ["bad"]}, 400, "provider_error"),
        ({}, 302, "provider_error"),
        ({}, 500, "provider_error"),
    ],
)
async def test_device_http_response(hass, body, status, error):
    """OAuth errors are classified without leaking response bodies or following redirects."""
    client = make_client(hass)
    response = MagicMock(status=status, json=AsyncMock(return_value=body))
    context = AsyncMock()
    context.__aenter__.return_value = response
    session = MagicMock()
    session.post.return_value = context
    with patch.object(client, "_get_http_session", AsyncMock(return_value=session)):
        if error:
            with pytest.raises(DeviceGrantError, match=error):
                await client._device_request("https://issuer/device", {})
        else:
            assert await client._device_request("https://issuer/device", {}) == body
    assert session.post.call_args.kwargs["allow_redirects"] is False


async def test_device_http_transport_failure(hass):
    """Connection failures back off without exposing secrets in logs."""
    client = make_client(hass)
    with (
        patch.object(
            client, "_get_http_session", AsyncMock(side_effect=aiohttp.ClientError())
        ),
        pytest.raises(DeviceGrantError, match="temporarily_unavailable"),
    ):
        await client._device_request("https://issuer/device", {})


@pytest.mark.parametrize("secret", [None, "client-secret"])
async def test_redeem_validated_identity(hass, secret):
    """Device tokens use the existing JWT and userinfo/role validators, without PKCE nonce."""
    client = make_client(hass, client_secret=secret)
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(
            client,
            "_device_request",
            AsyncMock(return_value={"id_token": "id", "access_token": "access"}),
        ) as request,
        patch.object(
            client, "_parse_id_token", AsyncMock(return_value={"sub": "alice"})
        ) as parse,
        patch.object(
            client, "parse_user_details", AsyncMock(return_value=USER)
        ) as details,
    ):
        assert (
            await client.async_poll_device_authorization("server-only-secret") == USER
        )
    parse.assert_awaited_once_with("id")
    details.assert_awaited_once_with({"sub": "alice"}, "access")
    sent = request.call_args.args[1]
    assert sent["grant_type"] == DEVICE_GRANT
    assert sent["device_code"] == "server-only-secret"
    assert sent.get("client_secret") == secret
    assert "code_verifier" not in sent


@pytest.mark.parametrize(
    "tokens", [{}, {"id_token": "id"}, {"id_token": "", "access_token": "access"}]
)
async def test_reject_incomplete_token_response(hass, tokens):
    """Neither missing nor empty tokens can authenticate an app."""
    client = make_client(hass)
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(client, "_device_request", AsyncMock(return_value=tokens)),
        pytest.raises(DeviceGrantError, match="invalid_response"),
    ):
        await client.async_poll_device_authorization("secret")


@pytest.mark.parametrize("invalid", [None, OIDCUserinfoInvalid()])
async def test_reject_invalid_identity(hass, invalid):
    """Signature failures and mismatched userinfo subjects fail closed."""
    client = make_client(hass)
    parse = (
        AsyncMock(return_value=None)
        if invalid is None
        else AsyncMock(side_effect=invalid)
    )
    with (
        patch.object(
            client, "_fetch_discovery_document", AsyncMock(return_value=DOCUMENT)
        ),
        patch.object(
            client,
            "_device_request",
            AsyncMock(return_value={"id_token": "id", "access_token": "access"}),
        ),
        patch.object(client, "_parse_id_token", parse),
        pytest.raises(DeviceGrantError),
    ):
        await client.async_poll_device_authorization("secret")


def manager_for(hass):
    """Real state store with controllable provider and polling client."""
    states = StateStore(hass)
    state_id = states.create_state("https://ha/auth/authorize", "127.0.0.1")
    states.create_device_code(
        state_id,
        {"model": None, "platform": "iOS", "system": None, "app_version": None},
    )
    client = MagicMock(
        async_start_device_authorization=AsyncMock(return_value=grant()),
        async_poll_device_authorization=AsyncMock(return_value=USER),
    )
    provider = MagicMock(async_can_log_in=AsyncMock(return_value=True))
    return DeviceGrantManager(hass, client, provider, states), state_id


async def test_manager_start_and_shutdown(hass):
    """Start reserves one bounded task, removes the competing manual code and cancels cleanly."""
    manager, state_id = manager_for(hass)
    result = await manager.async_start(state_id, "127.0.0.1")
    assert result is not None
    assert manager.states.get_data()[state_id]["device_code"] is None
    assert await manager.async_start(state_id, "127.0.0.1") is None
    await manager.async_close()
    assert not manager._tasks
    assert await manager.async_start(state_id, "127.0.0.1") is None


@pytest.mark.parametrize(
    "reason", ["wrong_ip", "capacity", "provider", "expired_during_request"]
)
async def test_manager_start_fallback(hass, reason):
    """Invalid states, capacity and provider errors leave the original fallback available."""
    manager, state_id = manager_for(hass)
    if reason == "capacity":
        manager._starting = MAX_DEVICE_GRANTS
    elif reason == "provider":
        manager.client.async_start_device_authorization.side_effect = DeviceGrantError(
            "unauthorized_client"
        )
    elif reason == "expired_during_request":

        async def expire():
            manager.states.expire_device_grant(state_id)
            return grant()

        manager.client.async_start_device_authorization.side_effect = expire
    result = await manager.async_start(
        state_id, "wrong" if reason == "wrong_ip" else "127.0.0.1"
    )
    assert result is None


@pytest.mark.parametrize(
    ("outcomes", "allowed", "expected_delays", "success"),
    [
        ([USER], True, [5], True),
        ([DeviceGrantError("authorization_pending"), USER], True, [5, 5], True),
        ([DeviceGrantError("slow_down"), USER], True, [5, 10], True),
        ([DeviceGrantError("temporarily_unavailable"), USER], True, [5, 10], True),
        ([DeviceGrantError("access_denied")], True, [5], False),
        ([USER | {"role": "invalid"}], True, [5], False),
        ([USER], False, [5], False),
        ([TimeoutError()], True, [5], False),
    ],
)
async def test_manager_polling(hass, outcomes, allowed, expected_delays, success):
    """Polling interval/backoff and HA authorization run independently of the browser stream."""
    manager, state_id = manager_for(hass)
    manager.client.async_poll_device_authorization.side_effect = outcomes
    manager.provider.async_can_log_in.return_value = allowed
    with patch(
        "custom_components.auth_oidc.stores.device_grant.asyncio.sleep", AsyncMock()
    ) as sleep:
        await manager._poll(state_id, "127.0.0.1", grant())
    assert [call.args[0] for call in sleep.await_args_list] == expected_delays
    assert manager.states.is_state_ready(state_id, "127.0.0.1") == success
    if success:
        assert manager.states.pop_userinfo_for_state(state_id, "wrong") is None
        assert manager.states.pop_userinfo_for_state(state_id, "127.0.0.1") == USER
        assert manager.states.pop_userinfo_for_state(state_id, "127.0.0.1") is None


async def test_manager_expiry_and_eviction(hass):
    """An expired or evicted app session cannot receive a later provider approval."""
    manager, state_id = manager_for(hass)
    with patch(
        "custom_components.auth_oidc.stores.device_grant.asyncio.sleep", AsyncMock()
    ):
        await manager._poll(state_id, "127.0.0.1", grant(expires_in=1))
    manager.client.async_poll_device_authorization.assert_not_awaited()
    assert not manager.states.is_state_valid(state_id, "127.0.0.1")

    manager, state_id = manager_for(hass)

    async def evict(_delay):
        manager.states.expire_device_grant(state_id)

    with patch("custom_components.auth_oidc.stores.device_grant.asyncio.sleep", evict):
        await manager._poll(state_id, "127.0.0.1", grant())
    manager.client.async_poll_device_authorization.assert_not_awaited()


def test_prepare_rejects_unowned_or_ready_states(hass):
    """Preparing a grant cannot extend another client's state or replace a ready login."""
    manager, state_id = manager_for(hass)
    assert not manager.states.prepare_device_grant("missing", "127.0.0.1", 600)
    assert not manager.states.prepare_device_grant(state_id, "wrong", 600)
    manager.states.set_userinfo_for_state(state_id, USER)
    assert not manager.states.prepare_device_grant(state_id, "127.0.0.1", 600)


@pytest.mark.parametrize(
    ("ua", "ios"),
    [
        ("Home Assistant iOS", True),
        ("iPad", True),
        ("iPhone", True),
        ("Android", False),
    ],
)
def test_browser_handoff_platform(ua, ios):
    """Apple uses the new-window browser hook; Android uses cross-host navigation."""
    assert client_is_ios(ua) == ios


@pytest.mark.parametrize("failure", [None, "audience", "expired", "userinfo"])
async def test_device_grant_with_real_signed_tokens(hass, failure):
    """Exercise discovery, HTTP requests, JWT verification and userinfo together."""
    client = OIDCClient(
        hass, MockOIDCServer.get_discovery_url(), "test-client", "openid profile"
    )
    try:
        with mock_oidc_responses() as server:
            document, _ = server._get_discovery_document()
            document["device_authorization_endpoint"] = BASE_URL + "/device"
            server.response_overrides["/.well-known/openid-configuration"] = (
                document,
                200,
            )
            server.response_overrides["/device"] = (
                RESPONSE
                | {
                    "verification_uri": BASE_URL + "/verify",
                    "verification_uri_complete": BASE_URL
                    + "/verify?user_code=ABCD-EFGH",
                },
                200,
            )
            if failure == "audience":
                server._scenario["id_token_claims"] = {"aud": "another-client"}
            elif failure == "expired":
                server._scenario["id_token_claims"] = {"exp": 0}
            elif failure == "userinfo":
                server.response_overrides["/userinfo"] = ({"sub": "another-user"}, 200)
            server.response_overrides["/token"] = (
                {
                    "id_token": server._create_id_token({"client_id": ["test-client"]}),
                    "access_token": "access",
                    "token_type": "Bearer",
                },
                200,
            )
            authorization = await client.async_start_device_authorization()
            if failure:
                with pytest.raises(DeviceGrantError):
                    await client.async_poll_device_authorization(
                        authorization.device_code
                    )
            else:
                user = await client.async_poll_device_authorization(
                    authorization.device_code
                )
                assert user["sub"] == server.get_final_subject()
                assert user["username"] == "testuser"
    finally:
        await client.async_close()
