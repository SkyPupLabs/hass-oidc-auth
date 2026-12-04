"""OAuth device authorization types, kept separate from the app's manual codes."""

from dataclasses import dataclass, field

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


@dataclass(frozen=True)
class DeviceAuthorization:
    """Validated provider response; only the user-facing fields go into HTML."""

    device_code: str = field(repr=False)
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None
    expires_in: int
    interval: int


class DeviceGrantError(Exception):
    """A safe error identifier, never a provider body containing credentials."""

    def __init__(self, error: str) -> None:
        self.error = error
        super().__init__(error)
