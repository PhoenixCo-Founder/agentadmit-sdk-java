# Changelog

## Unreleased (2.1.0)

- Confirm each time: amount, currency and payee. `AgentAdmitFilter.Options.withActionMoney(ActionMoney.Provider)` sends `action_amount`, `action_currency` and `action_payee` on the verify call exactly as given; a provider that throws fails the call with HTTP 500 `server_error` before verify; the hosted 400 with `invalid_fields` naming action fields is `AgentAdmitException.ActionFieldsRejectedError` (filter: 500 `server_error`, was 502 `introspection_failed`); money on a route whose scope cannot be resolved fails the call with 500 before verify; `ActionConfirmation` and `ActionDecline` carry `amount`, `currency`, `payee` when the hosted block has them as strings.
- On a filter with an action summary or an action money option, the request body is bounded before it is buffered (`Options.withMaxBodyBytes`, default 10 MiB): a larger body is HTTP 413 `request_too_large`; a body that cannot be read in full is HTTP 400 `invalid_request` (summary only) or HTTP 500 (money), never passed on in part. This applies to summary-only filters too.
- `AgentAdmitFilter.Options.forScopes(Set<String>)`: the summary and money options apply only on routes whose scope (resolved through the `RequiredScopeResolver`, the Spring MVC handler mapping) is in the set, decided before the body is read; every other route keeps its body, form parameters and multipart parts and is verified as with `defaults()`. Needs a resolver (the constructor throws without one); an empty set is refused. Without it the options apply on every request with an AgentAdmit token, as before. If the lookup before dispatch fails and the call still reaches a handler whose `@RequireScope` is in the set, the scope aspect answers HTTP 500 `server_error` and the handler does not run (`DECLARED_SCOPE_ATTRIBUTE`, `ACTION_BODY_SCOPES_ATTRIBUTE`). The same check runs on every call whose verify carried an amount, with or without `forScopes` (`ACTION_MONEY_SENT_ATTRIBUTE`); the attributes are written or removed on every verify, and so are `agentadmit.actionConfirmation`, `agentadmit.auditRowId`, `agentadmit.designatedAgent` and `agentadmit.agentReported` (a forward through the filter never keeps an earlier pass's values); automatic outcome reporting reports only against the row of its own pass. A `forScopes` scope longer than 120 characters is refused.

## 2.0.0 (2026-12)

**Breaking: Spring is now an optional dependency.** See README "Upgrading from 1.x".

- 1.x declared `spring-boot-starter-web` and `spring-boot-starter-aop` 3.2.0 as compile dependencies. Apps without their own Spring Boot version management (plain Java, non-Boot Spring MVC, WARs) received Spring Boot 3.2.0, Spring Framework 6.1.1, embedded Tomcat 10.1.16 and logback 1.4.11, versions with published security advisories and no upstream support. Apps with a Spring Boot parent, an imported BOM or their own newer starters got their own versions.
- 2.0.0 declares the Spring modules the code uses (`spring-boot-autoconfigure`, `spring-webmvc`, `spring-aop`, `aspectjweaver`) as optional and the servlet API as provided. Runtime dependencies passed on to apps: `jackson-databind` and `slf4j-api` only.
- Supported: Spring Boot 3.5.x and 4.0.x, 4.1.x, 4.2.x; Java 17+. CI builds and tests on each line and runs the jar inside consumer apps of each line (Maven and Gradle).
- Auto-configuration: the filter, required-scope resolver and scope aspect register only in a servlet (Spring MVC) app; the HTTP clients register in any Spring Boot app.
- Fails closed: in a servlet app without AspectJ, startup stops with a message naming `spring-boot-starter-aop` (Boot 3.5) or `spring-boot-starter-aspectj` (Boot 4.x), because `@RequireScope` endpoints would otherwise accept a token of any scope.
- No change to the AgentAdmit API calls, scopes, or token handling.

Releases before 2.0.0: see the GitHub releases page.
