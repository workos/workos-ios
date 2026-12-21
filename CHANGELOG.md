# Changelog

## [0.12.0](https://github.com/workos/workos-ios/compare/v0.11.0...v0.12.0) (2026-12-21)

* [#67](https://github.com/workos/workos-ios/pull/67) feat(generated): regenerate from spec (1 change)

  **Features**
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added `AuthentikOIDC` to `ProfileConnectionType`
    * Added `AuthentikSAML` to `ProfileConnectionType`
    * Added `KeycloakOIDC` to `ProfileConnectionType`

## [0.11.0](https://github.com/workos/workos-ios/compare/v0.10.0...v0.11.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* ship the public-client surface only ([#64](https://github.com/workos/workos-ios/issues/64))
* **transport:** Type network failures as not-sent or outcome-unknown ([#60](https://github.com/workos/workos-ios/issues/60))

### Features

* **agents:** Add endpoint `GET /agents/registrations` ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))
* **agents:** Change agents API surface ([#55](https://github.com/workos/workos-ios/issues/55)) ([d28a42e](https://github.com/workos/workos-ios/commit/d28a42eaf8067453e537cdc3ecc5576c2e9361ce))
* **authkit:** Add the WorkOSAuthKit target with native sign-in ([#62](https://github.com/workos/workos-ios/issues/62)) ([cba0ebf](https://github.com/workos/workos-ios/commit/cba0ebfbd3e48f6f2a46cedad75ba56d41579d45))
* **connect:** Add Connect API surface ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))
* **directory_sync:** Change directory sync API surface ([#55](https://github.com/workos/workos-ios/issues/55)) ([d28a42e](https://github.com/workos/workos-ios/commit/d28a42eaf8067453e537cdc3ecc5576c2e9361ce))
* **generated:** AdminPortal, Agents, ApiKeys, AuditLogs, Authorization, ClientApi, Connect, DirectorySync, Events, FeatureFlags, Groups, MultiFactorAuth, OrganizationDomains, OrganizationMembership, Organizations, OrganizationsIssuerTrusts, Pipes, PlatformTeams, ProtectedResources, Radar, SSO, UserManagement, Vault, Webhooks, Widgets (batch 8927f73d) ([#65](https://github.com/workos/workos-ios/issues/65)) ([da3e971](https://github.com/workos/workos-ios/commit/da3e9717cb738b9670871de29de6c2bfb96b2e38))
* **organizations:** Add organization API surface ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))
* **session:** Add a session manager for public clients ([#61](https://github.com/workos/workos-ios/issues/61)) ([07922ff](https://github.com/workos/workos-ios/commit/07922ffd2031cc733db329463e3c69fd5ad2f91f))
* ship the public-client surface only ([#64](https://github.com/workos/workos-ios/issues/64)) ([ba5bde0](https://github.com/workos/workos-ios/commit/ba5bde03a67ed03f2d57fb32e3ce97f5a1108fbb))
* **sso:** Add SSO API surface ([#55](https://github.com/workos/workos-ios/issues/55)) ([d28a42e](https://github.com/workos/workos-ios/commit/d28a42eaf8067453e537cdc3ecc5576c2e9361ce))
* **transport:** Type network failures as not-sent or outcome-unknown ([#60](https://github.com/workos/workos-ios/issues/60)) ([895aee5](https://github.com/workos/workos-ios/commit/895aee503476661cf8de1ad10ac823f5f8056887))
* **user_management:** Add user management API surface ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))
* **webhooks:** Add webhook API surface ([#55](https://github.com/workos/workos-ios/issues/55)) ([d28a42e](https://github.com/workos/workos-ios/commit/d28a42eaf8067453e537cdc3ecc5576c2e9361ce))


### Bug Fixes

* **connect:** Change errors for endpoint `POST /authkit/oauth2/complete` ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))
* **events:** Updated model `EventSchema` ([#55](https://github.com/workos/workos-ios/issues/55)) ([d28a42e](https://github.com/workos/workos-ios/commit/d28a42eaf8067453e537cdc3ecc5576c2e9361ce))
* honor HTTP-date Retry-After and cap the wait at 60 seconds ([#58](https://github.com/workos/workos-ios/issues/58)) ([ee923c3](https://github.com/workos/workos-ios/commit/ee923c3a24d4dc903744f66b75ab573517572fa1))
* **user_management:** Change errors for endpoint `POST /user_management/authenticate` ([#57](https://github.com/workos/workos-ios/issues/57)) ([21b5301](https://github.com/workos/workos-ios/commit/21b530163586b62c8d61a12a52995b10b10cfdd1))

## [0.10.0](https://github.com/workos/workos-ios/compare/v0.9.0...v0.10.0) (2026-11-13)


### Features

* **directory_sync:** Change directory sync API surface ([#53](https://github.com/workos/workos-ios/issues/53)) ([ad8e222](https://github.com/workos/workos-ios/commit/ad8e22274bb4a93cbb908dc12cb796a186875f56))
* **pipes:** Update Pipes API surface ([#53](https://github.com/workos/workos-ios/issues/53)) ([ad8e222](https://github.com/workos/workos-ios/commit/ad8e22274bb4a93cbb908dc12cb796a186875f56))
* **sso:** Update SSO API surface ([#54](https://github.com/workos/workos-ios/issues/54)) ([886e152](https://github.com/workos/workos-ios/commit/886e152542327facd3a06f37bd7b61981550ea36))


### Bug Fixes

* **session:** Reject non-user access tokens in session authentication ([#51](https://github.com/workos/workos-ios/issues/51)) ([4eb6a8d](https://github.com/workos/workos-ios/commit/4eb6a8decd76c056f167b9d92dfd9df0aff96a2e))

## [0.9.0](https://github.com/workos/workos-ios/compare/v0.8.0...v0.9.0) (2026-11-04)


### Features

* **events:** Change events API surface ([#49](https://github.com/workos/workos-ios/issues/49)) ([d616b1f](https://github.com/workos/workos-ios/commit/d616b1fa8ef4fc3e38ce26574c0d8c0dc0047ffb))
* **feature_flags:** Add feature flag API surface ([#49](https://github.com/workos/workos-ios/issues/49)) ([d616b1f](https://github.com/workos/workos-ios/commit/d616b1fa8ef4fc3e38ce26574c0d8c0dc0047ffb))
* **pipes:** Change Pipes API surface ([#49](https://github.com/workos/workos-ios/issues/49)) ([d616b1f](https://github.com/workos/workos-ios/commit/d616b1fa8ef4fc3e38ce26574c0d8c0dc0047ffb))
* **webhooks:** Add webhook API surface ([#49](https://github.com/workos/workos-ios/issues/49)) ([d616b1f](https://github.com/workos/workos-ios/commit/d616b1fa8ef4fc3e38ce26574c0d8c0dc0047ffb))


### Bug Fixes

* **events:** Updated model `EventSchema` ([#49](https://github.com/workos/workos-ios/issues/49)) ([d616b1f](https://github.com/workos/workos-ios/commit/d616b1fa8ef4fc3e38ce26574c0d8c0dc0047ffb))

## [0.8.0](https://github.com/workos/workos-ios/compare/v0.7.0...v0.8.0) (2026-10-19)


### Features

* **admin_portal:** SDK surface change: `AdminPortal.createRevokeLink` was renamed to `AdminPortal.revokeLink` ([#44](https://github.com/workos/workos-ios/issues/44)) ([27b819a](https://github.com/workos/workos-ios/commit/27b819a3d0e45d185fa05d1ecf15a7756fbda3e1))
* **admin_portal:** Update admin portal API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **audit_logs:** Update audit log API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **authorization:** Update authorization API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **feature_flags:** Update feature flag API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **generated:** AdminPortal, Agents, ApiKeys, AuditLogs, Authorization, ClientApi, Connect, DirectorySync, Events, FeatureFlags, Groups, MultiFactorAuth, OrganizationDomains, OrganizationMembership, Organizations, Pipes, PipesProvider, PlatformTeams, Radar, SSO, UserManagement, Vault, Webhooks, Widgets (batch aeefef11) ([#46](https://github.com/workos/workos-ios/issues/46)) ([65b159a](https://github.com/workos/workos-ios/commit/65b159aa6f6dbae773a5b499bfb56eecf9d26871))
* **generated:** Authorization (batch c64ce1e7) ([#38](https://github.com/workos/workos-ios/issues/38)) ([fd9162a](https://github.com/workos/workos-ios/commit/fd9162ae193c8a87bad495f1496535dcfb8f93e3))
* **organizations:** Update organization API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **pipes:** Change Pipes API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **pipes:** Update Pipes API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **radar:** Update radar API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **user_management:** Update user management API surface ([#43](https://github.com/workos/workos-ios/issues/43)) ([59e0fee](https://github.com/workos/workos-ios/commit/59e0fee282fe5a8bb8588c2a657d13163f577a5f))
* **user_management:** Update user management API surface ([#44](https://github.com/workos/workos-ios/issues/44)) ([27b819a](https://github.com/workos/workos-ios/commit/27b819a3d0e45d185fa05d1ecf15a7756fbda3e1))


### Bug Fixes

* **auth:** support public-client session refresh ([#42](https://github.com/workos/workos-ios/issues/42)) ([bbda327](https://github.com/workos/workos-ios/commit/bbda32754d12f9fe14548571704484a32b40fc55))
* **user_management:** Change errors for endpoint `POST /user_management/authenticate` ([#44](https://github.com/workos/workos-ios/issues/44)) ([27b819a](https://github.com/workos/workos-ios/commit/27b819a3d0e45d185fa05d1ecf15a7756fbda3e1))

## [0.7.0](https://github.com/workos/workos-ios/compare/v0.6.0...v0.7.0) (2026-09-18)


### ⚠ BREAKING CHANGES

* **sso:** Change SSO API surface ([#32](https://github.com/workos/workos-ios/issues/32))

### Features

* **admin_portal:** Change admin portal API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))
* **agents:** Add parameter `AgentsSessions.list.organization_id` ([#34](https://github.com/workos/workos-ios/issues/34)) ([75cb82b](https://github.com/workos/workos-ios/commit/75cb82b321c3e24ad425c06bc3227655ed10f073))
* **audit_logs:** Change audit log API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))
* **authorization:** Change authorization API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))
* **events:** Change events API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))
* **pipes:** SDK surface change: Parameter "requestOptions" moved from position 3 to 4 on "Pipes.createDataIntegrationCredential" ([#28](https://github.com/workos/workos-ios/issues/28)) ([164233e](https://github.com/workos/workos-ios/commit/164233edac998b8f7d9631af043f69a4b02db4c7))
* **pipes:** Update Pipes API surface ([#34](https://github.com/workos/workos-ios/issues/34)) ([75cb82b](https://github.com/workos/workos-ios/commit/75cb82b321c3e24ad425c06bc3227655ed10f073))
* **sso:** Change SSO API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))
* **sso:** Change SSO API surface ([#32](https://github.com/workos/workos-ios/issues/32)) ([1403b3a](https://github.com/workos/workos-ios/commit/1403b3affc84bd2ba2aeecca34e79d77ebd30629))
* **user_management:** Add user management API surface ([#34](https://github.com/workos/workos-ios/issues/34)) ([75cb82b](https://github.com/workos/workos-ios/commit/75cb82b321c3e24ad425c06bc3227655ed10f073))
* **user_management:** Change user management API surface ([#30](https://github.com/workos/workos-ios/issues/30)) ([9d94129](https://github.com/workos/workos-ios/commit/9d94129b6e5c0b279283c0be882ff256df91ed80))


### Bug Fixes

* **auth:** verify sealed-session access tokens ([#33](https://github.com/workos/workos-ios/issues/33)) ([2b1da37](https://github.com/workos/workos-ios/commit/2b1da37c3ae4108e5658fd114e43caaf6c33f036))
* **multi_factor_auth:** Change errors for endpoint `POST /auth/factors/{id}/challenge` ([#36](https://github.com/workos/workos-ios/issues/36)) ([f332606](https://github.com/workos/workos-ios/commit/f33260622ecb299458e074d9eb29847f0ddfdab8))
* **multi_factor_auth:** Change errors for endpoint `POST /auth/factors/{id}/challenge` ([#37](https://github.com/workos/workos-ios/issues/37)) ([9da3c08](https://github.com/workos/workos-ios/commit/9da3c08901da1c311de2911648953829af100328))
* **pipes:** Move organization connected-account operations onto Pipes ([#37](https://github.com/workos/workos-ios/issues/37)) ([9da3c08](https://github.com/workos/workos-ios/commit/9da3c08901da1c311de2911648953829af100328))
* **pipes:** Update Pipes API surface ([#34](https://github.com/workos/workos-ios/issues/34)) ([75cb82b](https://github.com/workos/workos-ios/commit/75cb82b321c3e24ad425c06bc3227655ed10f073))

## [0.6.0](https://github.com/workos/workos-ios/compare/v0.5.0...v0.6.0) (2026-09-01)


### ⚠ BREAKING CHANGES

* **agents:** SDK surface change: Parameter "sessionSettings" moved from position 1 to 4 on "Agents.createBlueprint" ([#27](https://github.com/workos/workos-ios/issues/27))

### Features

* **agents:** Add blueprint, instance, and session endpoints ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **agents:** SDK surface change: Parameter "sessionSettings" moved from position 1 to 4 on "Agents.createBlueprint" ([#27](https://github.com/workos/workos-ios/issues/27)) ([b0b3a37](https://github.com/workos/workos-ios/commit/b0b3a37461a76ba22b16b91c053cbc35c2df002f))
* **audit_logs:** Change retentionPeriodInDays param to a retention union supporting retention periods ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **organizations:** Add IT contacts endpoints ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **platform_teams:** Add Platform Teams service ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **sso:** Add connection management and SAML certificate endpoints ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **sso:** Make code optional on getProfileAndToken ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **user_management:** Add email-completion grant and waitlist endpoints ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))
* **webhooks:** Add agent instance and blueprint webhook event types ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))


### Bug Fixes

* **sso:** Remove DiscordOAuth, GrokOAuth, and XOAuth from connection type enums ([#23](https://github.com/workos/workos-ios/issues/23)) ([9af71f0](https://github.com/workos/workos-ios/commit/9af71f015b36051b35a40c58f6b3de7945c18e31))


### Miscellaneous Chores

* release 0.6.0 ([3dfad4a](https://github.com/workos/workos-ios/commit/3dfad4aaf726d828cd903ca822c056886319b2cb))

## [0.5.0](https://github.com/workos/workos-ios/compare/v0.4.0...v0.5.0) (2026-08-11)


### Features

* **events:** Change required status for parameter `Events.list.events` ([#20](https://github.com/workos/workos-ios/issues/20)) ([3aa63f0](https://github.com/workos/workos-ios/commit/3aa63f031e866d21b4f2975025295f952b84e130))
* **groups:** SDK surface change: Parameter "requestOptions" moved from position 5 to 6 on "Groups.listOrganizationGroups" ([#20](https://github.com/workos/workos-ios/issues/20)) ([3aa63f0](https://github.com/workos/workos-ios/commit/3aa63f031e866d21b4f2975025295f952b84e130))
* **user_management:** SDK surface change: Parameter type changed for "verificationId" on "UserManagement.authenticateWithRadarSmsChallenge" ([#20](https://github.com/workos/workos-ios/issues/20)) ([3aa63f0](https://github.com/workos/workos-ios/commit/3aa63f031e866d21b4f2975025295f952b84e130))


### Bug Fixes

* parse AuthKit Actions request into flat ActionContext ([#19](https://github.com/workos/workos-ios/issues/19)) ([8ee6a8d](https://github.com/workos/workos-ios/commit/8ee6a8d0388d0a995829dd9d14ca918d8bbbf52f))

## [0.4.0](https://github.com/workos/workos-ios/compare/v0.3.0...v0.4.0) (2026-07-28)


### Features

* **generated:** SSO (batch 16283437) ([#16](https://github.com/workos/workos-ios/issues/16)) ([9a64edc](https://github.com/workos/workos-ios/commit/9a64edc7e10ae212993525ae0b9220ebb2a0ab24))
* **pipes:** SDK surface change: Parameter "requestOptions" moved from position 4 to 5 on "Pipes.authorizeDataIntegration" ([#14](https://github.com/workos/workos-ios/issues/14)) ([6849ca5](https://github.com/workos/workos-ios/commit/6849ca515b48e13d65a271f29b0640fd3fe024b0))

## [0.3.0](https://github.com/workos/workos-ios/compare/v0.2.1...v0.3.0) (2026-07-27)


### Features

* **helpers:** clientId override on PKCE code exchanges ([#12](https://github.com/workos/workos-ios/issues/12)) ([1653f68](https://github.com/workos/workos-ios/commit/1653f68c6184a056e8f7a07bd80f777f90145a4a))

## [0.2.1](https://github.com/workos/workos-ios/compare/v0.2.0...v0.2.1) (2026-07-27)


### Bug Fixes

* Detect revoked refresh token via invalid_grant regardless of status ([#10](https://github.com/workos/workos-ios/issues/10)) ([736e2db](https://github.com/workos/workos-ios/commit/736e2dbdd145e779b35e6036f4cadb1f58478b95))
* identify as iOS in the User-Agent header ([51d78f9](https://github.com/workos/workos-ios/commit/51d78f9c65c8efdf9ad89e35ba57c7bb675b76fa))

## [0.2.0](https://github.com/workos/workos-ios/compare/v0.1.1...v0.2.0) (2026-07-23)


### Features

* lower deployment targets to the iOS 16 generation ([#7](https://github.com/workos/workos-ios/issues/7)) ([8060ff2](https://github.com/workos/workos-ios/commit/8060ff28ccf593084e20b83328f7259616e325b8))

## [0.1.1](https://github.com/workos/workos-ios/compare/v0.1.0...v0.1.1) (2026-07-22)


### Bug Fixes

* **docs:** add root redirect to documentation landing page ([a746573](https://github.com/workos/workos-ios/commit/a74657356c1804455d0a9332efb0e346a6593acc))

## [0.1.0](https://github.com/workos/workos-ios/compare/v0.0.1...v0.1.0) (2026-07-21)


### Features

* hand-maintained non-spec endpoints and helper layer (H01-H19) ([6e63a62](https://github.com/workos/workos-ios/commit/6e63a62b0f58b8c2856b48268313a34842aaba3d))
* regenerate the docs content ([39e225a](https://github.com/workos/workos-ios/commit/39e225ae5547d9290c36ab6b01931bdd4a912cc8))


### Bug Fixes

* track Sources/WorkOS and Tests/WorkOSTests with canonical casing ([a1c6376](https://github.com/workos/workos-ios/commit/a1c6376405091be82633214e58d92cfce870edf1))

## [0.0.1]

First commit
