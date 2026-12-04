# Mobile browser login (fork)

This fork adds an opt-in OAuth 2.0 Device Authorization Grant (RFC 8628) for
Companion login. Desktop sign-in continues to use Authorization Code + PKCE.
There are no Companion app changes.

## Authentik setup

1. Keep the existing Home Assistant provider, scopes, signing key, subject mode,
   group mappings, client ID and secret. Changing the subject mode/issuer can
   change the HA account to which a user is linked.
2. Add `urn:ietf:params:oauth:grant-type:device_code` to that provider's allowed
   grants; retain `authorization_code` and `refresh_token`.
3. Create a flow with designation **Stage Configuration**, authentication
   **Require authentication**, and assign it as the active brand's **Default
   device code flow**. Authentik supplies the device-code/approval stages. Keep
   approval enabled, and compare the displayed code before authorizing.
4. Keep the normal authentication flow (including the Google source). Existing
   browser SSO is reused subject to Authentik's authentication policies.

The Authentik MCP can inspect providers, sources and flows, create this flow,
and set the brand's `flow_device_code`. Its provider-write tools only support
public clients and authorization-code/refresh grants. Enabling the device grant
on the existing confidential client therefore requires the Authentik admin UI.
Do not convert the client to public merely to fit the MCP write schema.

## Enable in Home Assistant

Install this fork's built `hass-oidc-auth.zip` through manual installation
(or HACS once a fork release is published). Extract its contents into
`/config/custom_components/auth_oidc`, replacing the previous integration files.
Keep a backup of `custom_components/auth_oidc` and working local HA credentials.
Under the integration's **Configure** options, enable **Open mobile sign-in in a
browser**, save, and restart HA. For a YAML installation:

```yaml
auth_oidc:
  # Keep your existing client, discovery, claims and role settings.
  features:
    mobile_device_grant: true
```

Do not create a second YAML integration if the integration is configured in the
UI. Do not edit HA's live `.storage` config-entry files.

## Expected behavior and fallback

Tap **Sign in with Authentik**. The button uses the returned
`verification_uri_complete`, falling back to `verification_uri` if the provider
does not supply a complete URL. The plain URI and provider `user_code` remain
visible for manual entry on the same or another device. HA keeps the secret
`device_code` and resulting tokens server-side and polls independently of SSE.

On iPhone/iPad, a new-window link invokes Companion's browser helper. That helper
respects its browser preferences, with the system URL opener as the default.
Android uses ordinary cross-host navigation to invoke its external-link handler;
the provider verification host must differ from the HA host.

After approval, return to the waiting HA app. It reconnects its SSE status stream
and finishes its original login. The integration cannot guarantee automatically
bringing the app to the foreground. No tokens or OAuth callbacks are sent through
generic `homeassistant://navigate` links. OS prompts, app suspension/termination,
browser preferences and the installed Companion version affect this behavior.

If a provider grant cannot start, the original HA six-digit-code flow is shown.
The **Use the original Home Assistant app code instead** link also starts a
separate original login. Provider and HA codes are deliberately not interchangeable.
Expired/denied grants offer a new attempt; codes cannot be reused to authenticate
another app session. Turn off the option and restart HA to roll back.

## Validation before deployment

Run the upstream Python formatting, lint, type and test checks, `npm test`, and
`npm run css`. On the actual iPhone and iPad, verify:

- The browser opens from a single deliberate tap and preserves the waiting app.
- Existing Authentik SSO and fresh **Continue with Google** both work.
- The verification code is prefilled and provider approval remains visible.
- Returning to HA completes the login, including after background suspension.
- Manual provider-code entry and the original HA-code fallback work.
- Denial, expiry, unsupported device grants and network interruption recover.
- Account restrictions, groups and local HA login behave as before.

Do not sign out the only working admin session to test this feature.
