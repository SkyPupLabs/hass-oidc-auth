"""Bounded server-side polling that survives an app WebView being suspended."""

import asyncio
import logging

from homeassistant.core import Event, HomeAssistant

from ..provider import OpenIDAuthProvider
from ..tools.device_grant import DeviceAuthorization, DeviceGrantError
from ..tools.oidc_client import OIDCClient
from .state_store import StateStore

_LOGGER = logging.getLogger(__name__)
MAX_DEVICE_GRANTS = 20


class DeviceGrantManager:
    """Own provider secrets and one polling task per pending app login."""

    def __init__(
        self,
        hass: HomeAssistant,
        client: OIDCClient,
        provider: OpenIDAuthProvider,
        states: StateStore,
    ) -> None:
        self.hass = hass
        self.client = client
        self.provider = provider
        self.states = states
        self._tasks: dict[str, asyncio.Task] = {}
        self._starting = 0
        self._closed = False

    async def async_start(
        self, state_id: str, ip: str | None
    ) -> DeviceAuthorization | None:
        """Start only for a live app state, falling back to manual HA codes on failure."""
        if (
            self._closed
            or not self.states.is_state_valid(state_id, ip)
            or state_id in self._tasks
            or len(self._tasks) + self._starting >= MAX_DEVICE_GRANTS
        ):
            return None
        self._starting += 1
        try:
            grant = await self.client.async_start_device_authorization()
        except DeviceGrantError as exc:
            _LOGGER.warning(
                "Mobile device authorization unavailable (%s); using manual app code",
                exc.error,
            )
            return None
        finally:
            self._starting -= 1
        if self._closed or not self.states.prepare_device_grant(
            state_id, ip, grant.expires_in
        ):
            return None
        self._tasks[state_id] = self.hass.async_create_background_task(
            self._poll(state_id, ip, grant), "OIDC mobile device authorization"
        )
        return grant

    async def _poll(
        self, state_id: str, ip: str | None, grant: DeviceAuthorization
    ) -> None:
        """Poll independently of SSE; never redeem more frequently after a reconnect."""
        interval = grant.interval
        loop = asyncio.get_running_loop()
        deadline = loop.time() + grant.expires_in
        try:
            while self.states.is_state_valid(state_id, ip):
                remaining = deadline - loop.time()
                if remaining <= interval:
                    await asyncio.sleep(max(remaining, 0))
                    break
                await asyncio.sleep(interval)
                if not self.states.is_state_valid(state_id, ip):
                    return
                try:
                    async with asyncio.timeout(max(deadline - loop.time(), 0)):
                        user = await self.client.async_poll_device_authorization(
                            grant.device_code
                        )
                except DeviceGrantError as exc:
                    if exc.error == "authorization_pending":
                        continue
                    if exc.error == "slow_down":
                        interval += 5
                        continue
                    if exc.error == "temporarily_unavailable":
                        interval *= 2
                        continue
                    _LOGGER.warning("Mobile device authorization ended (%s)", exc.error)
                    break
                if (
                    self.states.is_state_valid(state_id, ip)
                    and user["role"] != "invalid"
                    and await self.provider.async_can_log_in(user)
                    and self.states.is_state_valid(state_id, ip)
                ):
                    self.states.set_userinfo_for_state(state_id, user)
                    return
                break
        except TimeoutError:
            pass
        finally:
            self._tasks.pop(state_id, None)
            # A failed grant must never leave a redeemable app state behind.
            if not self.states.is_state_ready(state_id, ip):
                self.states.expire_device_grant(state_id)

    async def async_close(self, _event: Event | None = None) -> None:
        """Cancel all pending work before shutting down the integration."""
        self._closed = True
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
