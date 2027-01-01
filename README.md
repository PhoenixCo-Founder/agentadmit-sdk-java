# AgentAdmit SDK for Java (Spring Boot)

User-mediated AI agent authorization. Plug-and-play for any Spring Boot app.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) → Get your test keys → Install the SDK → Build.
> Test keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Quick Start

Add the SDK next to your app's own Spring Boot web and AOP starters. The SDK does not bring Spring, Tomcat or a logging backend: your app's Spring Boot version is what runs (see [Requirements](#requirements)).

```xml
<dependency>
    <groupId>com.agentadmit</groupId>
    <artifactId>agentadmit-sdk</artifactId>
    <version>2.1.0</version>
</dependency>
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-web</artifactId>
</dependency>
<!-- Spring Boot 4.x: spring-boot-starter-aspectj. Spring Boot 3.5: spring-boot-starter-aop. -->
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-aspectj</artifactId>
</dependency>
```

Gradle: `implementation 'com.agentadmit:agentadmit-sdk:2.1.0'` with the same two starters.

The SDK ships a Spring Boot auto-configuration (`META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`), so no `@ComponentScan` or manual bean registration is needed -- in a servlet (Spring MVC) app the filter and scope-enforcement aspect activate automatically when the jar is on the classpath.

Configure via `application.yml`:

```yaml
# application.yml
agentadmit:
  app-id: ${AGENTADMIT_APP_ID}
  api-key: ${AGENTADMIT_API_KEY}
  verify-url: https://api.agentadmit.com/api/v1/verify
```

If you set `verify-url` or `api-url`, give the final address: the SDK follows no redirect. Both must be HTTPS. Plain HTTP is only permitted on loopback addresses (`localhost`, `127.0.0.1`, `[::1]`) for local development -- any other non-HTTPS URL causes a configuration exception at startup.

On startup you will see one INFO log line confirming enforcement is active:

```
AgentAdmit scope enforcement is active (filter + aspect registered).
```

Put the consent gate in front of every path an agent may call, and name each handler's scope:

```java
// OrdersConsentConfig.java
// Agents: the data owner's consent for external agents, then the scope.
// People: passed through, so your own sign-in check decides.
@Configuration
public class OrdersConsentConfig {

  @Bean
  public FilterRegistrationBean<Filter> ordersConsent(
      AgentAdmitConfig config, IntrospectionClient introspection) {
    var consent = new ConsentClient(config);
    var read = new CallerConsentFilter(config, introspection, consent,
        new CallerConsentFilter.Options(null, null, "read:orders", null, false));
    // A route that changes something: also report how an agent's call ended.
    var create = new CallerConsentFilter(config, introspection, consent,
        new CallerConsentFilter.Options(null, null, "create:orders", null, false)
            .withOutcomeReporting());

    // A filter sees every method on its path: give each method its own gate.
    Filter byMethod = (req, res, chain) -> {
      switch (((HttpServletRequest) req).getMethod()) {
        case "GET", "HEAD" -> read.doFilter(req, res, chain);
        case "POST" -> create.doFilter(req, res, chain);
        case "OPTIONS" -> chain.doFilter(req, res);
        default -> ((HttpServletResponse) res).sendError(405);
      }
    };
    var registration = new FilterRegistrationBean<Filter>(byMethod);
    registration.addUrlPatterns("/api/orders"); // every path these scopes guard
    // After your own sign-in filter, in front of the SDK's AgentAdmitFilter.
    registration.setOrder(Ordered.LOWEST_PRECEDENCE - 10);
    return registration;
  }
}

// OrderController.java
@RestController
@RequestMapping("/api/orders")
public class OrderController {

  @GetMapping
  @RequireScopeIfAgent("read:orders")
  public List<Order> list(HttpServletRequest req) {
    return orderService.forUser(ownerId(req));
  }

  @PostMapping
  @RequireScopeIfAgent("create:orders")
  @ResponseStatus(HttpStatus.CREATED)
  public Order create(HttpServletRequest req, @RequestBody OrderRequest order) {
    return orderService.create(ownerId(req), order);
  }

  // Whose records: the user in the agent's token, or your own signed-in user.
  private String ownerId(HttpServletRequest req) {
    String userId = "agent".equals(req.getAttribute("agentadmit.authType"))
        ? (String) req.getAttribute("agentadmit.userId")
        : signedInUserId(req); // null if not signed in
    if (userId == null) {
      throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }
    return userId;
  }
}
```

- `CallerConsentFilter` is the gate for a path an agent may call. `@RequireScope` and `@RequireScopeIfAgent` check the scope only: they do not read whether the data owner allows external agents, so do not use one of them alone on an endpoint that serves a user's data. The gate does not sign people in; your handler does.
- **Order.** Spring Boot registers the SDK's `AgentAdmitFilter` by itself, without an order of its own, so it runs last. The gate has to run in front of it: `setOrder` above does that, and still leaves the gate behind Spring Security's filter chain. Since 2.1.0 the two share one verify call when they name the same scope. The other way round, or in 2.0.0, each call is verified and counted twice.
- `withOutcomeReporting()` on the gate is new in 2.1.0 (see [Outcome Reporting](#outcome-reporting)).

Your app now supports AI agent connections with:
- Scoped access control (you define the scopes)
- User-controlled connection duration
- Token generation and exchange
- Mandatory introspection (every agent request validated through AgentAdmit)
- Revocation

## Requirements

- **Java 17 or later.**
- **Spring Boot 3.5.x, 4.0.x, 4.1.x or 4.2.x** (Spring Framework 6.2 or 7.x), servlet stack (Spring MVC). CI builds and tests the SDK on each of these lines, and runs the jar it builds (compiled once on 3.5) inside a consumer app of each line.
  - Upstream support as read on Dec 9, 2026 (spring.io): 4.0.x until Dec 31, 2026, 4.1.x until Jul 31, 2027, 4.2.x until Dec 31, 2027 (open-source support). 3.5.x open-source support ended Jun 30, 2026 (commercial support continues); it stays in our range so a Boot 3 app can take an SDK fix without a framework major upgrade. For a new app take a 4.x line: advisories published in 2026 (read on spring.io on Dec 30, 2026: CVE-2026-59313 and CVE-2026-47890, rated low, and CVE-2026-47884, rated medium, for Spring Framework; CVE-2026-59414, rated critical, for Spring Boot) list no fixed open-source version for Spring Framework 6.2 or Spring Boot 3.5; the open-source fixes are in Spring Framework 7.0.9 and in Spring Boot 4.0.10 and 4.1.3. 3.4 and older are outside the range we build and test on.
- **AspectJ** through `spring-boot-starter-aop` (Boot 3.5) or `spring-boot-starter-aspectj` (Boot 4.x). `@RequireScope`, `@RequireScopeIfAgent` and `@RequirePresence` are enforced by an AspectJ aspect. If a servlet app runs without AspectJ, **startup fails** with a message naming the starter to add: without the aspect those endpoints would accept a valid token of any scope, so the SDK does not back off silently.
- **Without Spring:** the HTTP clients (`IntrospectionClient`, `TokensClient`, `AlertsClient`, `ConsentClient`) and `Webhooks` work in a plain Java app. Their only runtime dependencies are `jackson-databind` and `slf4j-api` (bring your own SLF4J backend if you want their log lines).
- In a Spring Boot app that is not a servlet web app (no Spring MVC, or a reactive app), the clients are registered as beans and the filter and aspect are not.

## Upgrading from 1.x

**Why 2.0.0.** 1.x declared `spring-boot-starter-web` and `spring-boot-starter-aop` 3.2.0 as ordinary compile dependencies. An app that manages its own Spring Boot version (a Spring Boot parent, an imported `spring-boot-dependencies` BOM, or its own newer starters) got its own versions. An app without that (plain Java, a Spring MVC app that is not Spring Boot, a WAR) received Spring Boot 3.2.0, Spring Framework 6.1.1, embedded Tomcat 10.1.16 and logback 1.4.11 from the SDK. Those versions are out of upstream support and have published security advisories (GitHub advisory database, Dec 9, 2026: 39 for `tomcat-embed-core` 10.1.16, 15 for `spring-webmvc` 6.1.1, 7 for `spring-web` 6.1.1, 1 for `spring-boot` 3.2.0). In 2.0.0 every Spring dependency is optional: the SDK never chooses your framework versions.

**What can break on upgrade, and the fix:**

1. **A Spring Boot app that uses `@RequireScope` but never declared an AOP starter** (it received AspectJ through the SDK): startup now fails with `AgentAdmit: @RequireScope, @RequireScopeIfAgent and @RequirePresence are enforced by an AspectJ aspect, and AspectJ ... is not on the classpath`. Add `spring-boot-starter-aop` (Boot 3.5) or `spring-boot-starter-aspectj` (Boot 4.x).
2. **An app that ran on Tomcat, Spring or logback only because the SDK brought them:** declare `spring-boot-starter-web` (and the AOP starter) yourself, on a supported Spring Boot line.
3. **Spring Boot 3.2 to 3.4:** outside the range 2.0.0 is built and tested on. Upgrade to 3.5.x or 4.x.

Apps with their own `spring-boot-starter-web` and AOP/AspectJ starter on Boot 3.5 or 4.x need no change. Plain-Java users of the clients lose only jars they never used.

**Staying on 1.x for now:** import a current `spring-boot-dependencies` BOM (or use a Spring Boot parent) so your Spring and Tomcat versions win over the ones 1.x declares.

## How It Works

1. User clicks "AgentAdmit" in your app
2. Selects scopes and connection duration
3. Gets a token to give to their AI agent
4. Agent exchanges the token for scoped API access
5. User revokes anytime

The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.

## Important

**Mandatory introspection.** All token validation goes through api.agentadmit.com. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and scope enforcement.

**Admin revocation.** As the app operator, you can revoke any user's agent connection via `TokensClient#revoke(connectionId, reason)`, which calls the AgentAdmit hosted service. Use this from your own admin controllers. The returned map holds the hosted answer as sent; once the hosted service issues one it includes `revocation_receipt`: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `revocation_receipt_unavailable` says why; the connection is revoked either way.

**Embeddable admin panel.** Drop the `<AgentAdmitAdminPanel>` React component into your admin section to view all agent connections, usage metrics, billing status, and revoke any connection without leaving your app. See the React SDK for details.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost.

## Consent Ledger (Caller-Identity Consent)

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify result already carries the verdict:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(token);
if (!result.consentGranted()) {
    // the data owner has switched external agents off: return your own 403
}
```

`consentGranted()` is false for an absent or malformed verdict too. The hosted service leaves the consent block out when it could not read the consent state, so when `result.consent()` is null, ask `ConsentClient.checkConsent(owner, ConsentClient.CALLER_CLASS_EXTERNAL_AGENT, scopeGroup)` before serving the request. `CallerConsentFilter` does this by itself.

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```java
ConsentClient consent = new ConsentClient(config);
Map<String, Object> verdict = consent.checkConsent("user_8842", ConsentClient.CALLER_CLASS_IN_APP_AI, null);
if (!Boolean.TRUE.equals(verdict.get("granted"))) {
    // do not run AI over this user's data
}
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write switches through `PUT /api/v1/consent/settings` from your backend; export the audit trail with `GET /api/v1/consent/export` (every plan).

**One-filter drop-in.** Instead of wiring the three paths by hand, `CallerConsentFilter` classifies the caller from the credential and evaluates the right independent path:

```java
CallerConsentFilter filter = new CallerConsentFilter(
    config, introspectionClient, consentClient,
    new CallerConsentFilter.Options(
        req -> req.getParameter("ownerId"),                       // resolveDataOwnerId
        req -> INTERNAL_SECRET.equals(req.getHeader("x-internal-ai"))
            ? "in_app_ai" : "human_session",                      // classifyNonAgent (credential structure, never caller input)
        "read:records",                                           // requiredScope (external agents)
        null,                                                     // scopeGroup
        false));                                                  // gateHuman
// Register after your own authentication filter. Downstream handlers read
// request attributes: agentadmit.callerClass, agentadmit.consent, and the
// standard agent attributes on the external-agent path.
```

In-app AI goes through the Consent Ledger and is refused when that gives no clear answer; the human path defers to your own permission model unless `gateHuman` is true. For an agent the data owner is the user in its token (`agentadmit.userId`), not the id in the address: check in your handler that the two agree. It is a consent gate, not an authenticator, so register it after your own authentication.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 2.1.0, an `AgentAdmitFilter` behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it names another scope, or a scope this gate did not name, uses another `IntrospectionClient`, or sends a summary, a body digest or money, and in every dispatch other than `REQUEST` (a forward, an include, an error dispatch), except the one that renders the result of an asynchronous handler (see [Outcome Reporting](#outcome-reporting)). Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `scopeGroup` set, since 2.1.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `classifyNonAgent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. Any other answer is treated as a person's call, and since 2.1.0 logged once as an error, without the value.
- **A confirm-each-time route with a summary or money.** Give the scope to one filter only: leave `requiredScope` out of the consent filter there and let the `AgentAdmitFilter` with the summary declare it. The consent filter sends no summary, digest or money, so a confirmation asked for by its own scoped verify would not cover them.

## Presence Verification (WebAuthn Step-Up)

The verify result can carry a `presence` block stating whether the human who authorized the connection completed a WebAuthn presence ceremony on the consent page. Older servers omit it, and connections minted without a ceremony arrive with `verified: false`. Check it on the introspection result:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(token);
if (!result.isPresenceVerified()) {
    // the connection was not authorized with a completed presence ceremony
}
```

`isPresenceVerified()` is strict and fails closed: it returns `true` only when the block is present and `verified` is a real boolean `true`. Absent, unverified, or malformed presence data all read as not verified, so responses from servers that predate the feature never pass.

For sensitive endpoints, enforce it declaratively the same way you enforce scopes:

```java
// Behind a CallerConsentFilter for this path, as in the Quick Start.
@PostMapping("/api/transfers")
@RequireScope("write:transfers")
@RequirePresence
public Receipt createTransfer(...) { ... }
```

Requests without an agent token get a 401 (matching `@RequireScope`); agent requests whose connection lacks a completed ceremony get a 403 `presence_required`. The raw `Presence` record (`verified`, `method`, `uv`, `verifiedAt`) is also available via `result.presence()` and the `agentadmit.presence` request attribute.

## Declared Purpose

Declared purpose: the user-facing reason recorded on the grant at the consent moment. It is a review-time record only, never an enforcement input — authorization decisions ride scopes, connection status, and consent.

Attach it when issuing a connection token (at most 300 characters):

```java
Map<String, Object> issued = tokensClient
    .issueToken("user_8842", List.of("read:orders"))
    .purpose("Reconcile Q3 invoices")
    .send();
```

When set, the SDK includes `purpose` in the token request body; when unset or null it is omitted. A purpose longer than 300 characters throws `IllegalArgumentException` before any request is sent.

The verify result carries it back for display:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(token);
String purpose = result.purpose(); // null when the grant carries no declared purpose
```

`result.purpose()` is `null` when the grant has no declared purpose or the server predates the feature. Surface it in audit views, admin panels, and connection-review UIs — do not branch authorization on it.

## User-Declared Intent

User-declared intent: the user's own words, typed at the consent moment. Where `purpose` is the app's words for why the connection exists, `user_intent` is what the user themselves said they wanted. It is a review-time record only, never an enforcement input — authorization decisions ride scopes, connection status, and consent.

Attach it when issuing a connection token (at most 300 characters):

```java
Map<String, Object> issued = tokensClient
    .issueToken("user_8842", List.of("read:orders"))
    .purpose("Reconcile Q3 invoices")
    .userIntent("Match my September invoices against the bank statement")
    .send();
```

When set, the SDK includes `user_intent` in the token request body; when unset or null it is omitted. An intent longer than 300 characters throws `IllegalArgumentException` before any request is sent.

It flows identically to purpose — recorded on the grant, carried on verify, stamped onto audit rows and ledger events. When the hosted presence ceremony runs, the user-declared intent is included in the verifiable-consent-evidence commitment.

The verify result carries it back for display:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(token);
String userIntent = result.userIntent(); // null when the grant carries no user-declared intent
```

`result.userIntent()` is `null` when the grant has no user-declared intent or the server predates the feature. Surface it in audit views, admin panels, and connection-review UIs — do not branch authorization on it.

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is for and, optionally, which AI model family it mainly uses. That is the user's statement, recorded with the grant; it is not a verified identity of the agent. Separately, an agent may report its own platform and model when it redeems the connection token; that is unverified too.

The verify response reports both on every introspection. The SDK surfaces them on the result as `designatedAgent()` and `agentReported()` (`null` when the connection carries none), and the filters set the request attributes `agentadmit.designatedAgent` and `agentadmit.agentReported` when they are present:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(token);

DesignatedAgent named = result.designatedAgent();   // agentId, name, source "user_declared", model
AgentReported reported = result.agentReported();    // platform, model (id, version)

String chosenName = named != null ? named.name() : "(not named)";
String chosenModel = named != null && named.model() != null ? named.model().name() : "(not named)";

// Inside a controller behind the filter:
DesignatedAgent fromRequest = (DesignatedAgent) request.getAttribute("agentadmit.designatedAgent");
```

Use `designatedAgent().name()` when you tell a user which of their connections did something: it is the name they chose. `agentId()` and `model().modelId()` are the ids of your list entries, or `null` when the user typed a name that is not on your list.

If your code redeems connection tokens with `TokensClient.exchange`, the five-argument form takes `agentPlatform` and an `AgentReported.Model` to send along what the agent says it runs on (since 1.14.1).

Do not branch authorization on either field. They are records for people reviewing a connection, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs. To act on a designation, use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or your list's block setting in the dashboard.

## App-Attested Presence

If your app gates token minting behind its own embedded passkey/WebAuthn ceremony, AgentAdmit never witnesses that ceremony (it is origin-bound), so by default the hosted service reports `presence.verified: false` for those connections. Attest the ceremony fact at issuance to close that gap — AFTER verifying and consuming your own fresh, purpose-bound attestation:

```java
import java.time.Instant;

Map<String, Object> issued = tokensClient
    .issueToken("user_42", List.of("read:orders"))
    .presence(AppAttestedPresence.of("my_webauthn", attestation.createdAt()))
    .send();
```

The SDK sends it as `presence: {verified: true, uv: true, method, verified_at}` — `verified`/`uv` are literal true by construction and cannot represent anything else. The hosted service validates freshness (10-minute window, 60 s future clock-skew slack) and stores the method provenance-marked `app:<method>` so app-attested facts stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the grant-event ledger, and the evidence API then carry `presence.verified: true` for the connection.

Honesty ceiling: this is your app's attestation, recorded and provenance-marked. It is not witnessed by AgentAdmit and not independently verifiable. Only attest a ceremony that verified the user with UV (biometric or PIN user verification); a ceremony without UV carries no presence fact, so do not set one. An out-of-contract method (`^[a-z0-9_]+$`, 1-60) or a missing timestamp throws `IllegalArgumentException` at construction, before any request; `verified_at` serializes RFC 3339 with an explicit offset (the hosted contract).

## Per-Call Audit Telemetry

Every verified call reports the exercised scope, endpoint, and method to your app's tamper-evident audit log on the hosted service. The SDK declares three optional fields on the introspection request body:

- `scope_used` — the single scope the route enforces for this call. In a Spring MVC app the filter resolves it automatically from the `@RequireScope` / `@RequireScopeIfAgent` annotation on the mapped handler method, before introspection runs.
- `endpoint` — the request path only. The query string is stripped before anything leaves your app (query strings can carry PII), and the path is truncated to 500 characters.
- `method` — the HTTP method, uppercased (capped at 20 characters).

Fields are sent whenever known and omitted when not — never null or empty strings. When a field is omitted, the audit row honestly records "not reported".

No code changes are required: Spring Boot auto-configuration wires a `RequiredScopeResolver` into `AgentAdmitFilter` so annotated routes declare their scope automatically. Direct client-library calls can declare telemetry explicitly:

```java
IntrospectionClient.IntrospectionResult result = introspectionClient.verify(
    token,
    VerifyTelemetry.of("read:orders", "/api/orders", "GET"));
```

`verify(token)` without telemetry keeps sending exactly `{token}`, unchanged.

`CallerConsentFilter` reports its configured scope too. It uses the hosted
consent-first guard, which resolves consent before scope so denied caller
classes receive no scope-state disclosure.

The hosted service also refuses calls it cannot honor even when the token itself is valid — for example when a required scope is not granted (`insufficient_scope`) or a bounded capability is exhausted (`bound_exceeded`). The SDK treats any `active: true` response that carries an `error` code as a denial: the filter writes a 403 with the canonical body for that code and the request never reaches your handler. Unknown refusal codes fail closed the same way, so new hosted enforcement features deny by default instead of passing through.

## Outcome Reporting

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it, per filter:

```java
new CallerConsentFilter.Options(null, null, "create:orders", null, false)
    .withOutcomeReporting();
```

The option is on `CallerConsentFilter` since 2.1.0, and on `AgentAdmitFilter`
as `AgentAdmitFilter.Options.withOutcomeReporting()` (with a summary:
`Options.withActionSummaryAndOutcomeReporting(...)`). On `AgentAdmitFilter` it
covers every route behind the filter, reads included. The report goes out after
the chain has returned and never changes the response. By the HTTP status:
below 400 is `executed`, 400 to 499 is `failed`, and since 2.1.0 500 to 599 is
`unknown`, because a server error does not say whether the change was stored
(before, it was `failed`, so rows written from 2.1.0 on differ). Nothing is
reported for a person, for in-app AI, or when the handler threw through the
filter. A failed report is a warning in the log (before 2.1.0 a debug line).

A report belongs to one verify call. A filter reports nothing for a call it
refuses itself. Filters that share a verify call (see
[Consent Ledger](#consent-ledger-caller-identity-consent)) send one report; a
filter that verified for itself has a row and a report of its own. When a filter
or a scope annotation behind the reporting filter refuses the call, the
reporting filter's row is reported by the status of that refusal: `failed` for a
403, `unknown` for a 500 or 503. On a route where two filters
verify for themselves, turn the option on at the last one only.

The status is the one the response has when the filter's chain returns: what a
filter in front makes of the response afterwards is not seen.

An asynchronous handler has no final status at that moment (it called
`startAsync`, or it returned a `DeferredResult` or a `Callable`). Since 2.1.0
nothing is reported for such a call: report it by hand once your result is
known.

**Report by hand** with the audit row id of the verified call,
`IntrospectionResult.auditRowId()` or the `agentadmit.auditRowId` request
attribute:

```java
/** A failed report must not change the answer your app gives. */
void report(String auditRowId, IntrospectionClient.Outcome outcome,
            IntrospectionClient.StatusClass statusClass) {
    if (auditRowId == null || auditRowId.isBlank()) {
        return;
    }
    try {
        introspectionClient.reportOutcome(auditRowId, outcome, statusClass);
    } catch (AgentAdmitException e) {
        log.warn("Outcome report failed", e);
    }
}

// In your job, when it ends:
report(job.auditRowId(), IntrospectionClient.Outcome.EXECUTED,
    IntrospectionClient.StatusClass.fromStatusCode(200));
```

The outcome is `EXECUTED`, `FAILED` or `UNKNOWN`; the status class is optional.
`Outcome.fromStatusCode(int)` (2.1.0) gives the outcome the option would
report for a status.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `IntrospectionClient.verify` itself, report with `result.auditRowId()`.

`reportOutcome` throws an `AgentAdmitException` when the report fails, so catch it as above: an uncaught one would turn a stored change into an error answer. A report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

Dispatcher types: Spring Boot registers a filter bean for `REQUEST`
dispatches only, so the filter runs once per request. If you register it for
`ASYNC` dispatches too, one kind of `ASYNC` pass is not verified a second
time: the dispatch in which Spring MVC renders the result of an asynchronous
handler (a `Callable` or a `DeferredResult`), when it has the same token,
method, path and query string as the call this filter was the last to
accept on the request. A second verify would find a confirm-each-time
confirmation already used. Nothing is reported for that pass. Every other
`ASYNC` dispatch, including one your own code makes with
`AsyncContext.dispatch`, is verified like a new call. `CallerConsentFilter`
treats the result dispatch of an external agent's call it accepted the same
way.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money, sending
or publishing on the user's behalf, deleting data, touching production. Mark
those scopes `confirm_each_time: true` when you register them, and the hosted
service requires a fresh human confirmation for every call that exercises
them, even inside a valid connection.

How a call flows:

1. The agent calls your route. `AgentAdmitFilter` verifies the token as usual,
   carrying the exercised scope, a `sha256:` digest of the raw request body,
   and the plain-language action summary you supply.
2. The hosted service refuses the first call with `confirmation_required` and
   stages a one-time ceremony for exactly that action. The filter returns 403
   with a `confirmation` block; the agent gives `confirmation.action_session_url`
   to the user.
3. The user confirms on AgentAdmit's hosted page with their passkey. The
   signature commits to the scope, method, endpoint, request digest, and the
   summary as sent. Only a signature from a passkey already on file for that
   user produces an attestation; the link alone confirms nothing.
4. The agent retries the same request with the header
   `X-AgentAdmit-Action-Attestation: <action_session_id>`. The SDK forwards it,
   the hosted service consumes the attestation once (exact action only), and
   the call proceeds. The audit row names the confirmation.

Register the filter with an action summary for the routes whose scopes are
confirm-each-time, and the consent filter in front of it:

```java
// The data owner's consent for external agents. No scope here: the
// AgentAdmitFilter behind it declares the scope, together with the summary.
@Bean
FilterRegistrationBean<CallerConsentFilter> confirmedRoutesConsent(
        AgentAdmitConfig config, IntrospectionClient introspectionClient) {
    var registration = new FilterRegistrationBean<>(new CallerConsentFilter(
        config, introspectionClient, new ConsentClient(config),
        new CallerConsentFilter.Options(null, null, null, null, false)));
    registration.addUrlPatterns("/api/payments"); // every confirm-each-time path
    registration.setOrder(Ordered.LOWEST_PRECEDENCE - 10);
    return registration;
}

@Bean
AgentAdmitFilter agentAdmitFilter(AgentAdmitConfig config,
                                  IntrospectionClient introspectionClient,
                                  RequiredScopeResolver scopeResolver) {
    return new AgentAdmitFilter(config, introspectionClient, scopeResolver,
        AgentAdmitFilter.Options.withActionSummary((request, body) ->
                "Pay " + trainerOf(body) + " $" + amountOf(body))
            // Every confirm-each-time scope this filter is there for.
            .forScopes(Set.of("write:payments")));
}

@PostMapping("/api/payments")
@RequireScope("write:payments")
public Payment pay(@RequestBody PaymentRequest request) { ... }
```

Name the scopes with `forScopes` (2.1.0). The hosted service asks for a
confirmation only when the verify call declares the scope. If the filter could
not resolve the scope before dispatch and the call still reaches the handler,
`@RequireScope` then answers 500 to a token that holds the scope (403 to one
that does not) and the handler does not run. Without `forScopes` such a call
would run on the standing grant alone when the token holds the scope.

`AgentAdmitFilter` on its own does not read the data owner's consent; behind
`CallerConsentFilter` it ends the call when its own verify answer refuses it
(2.1.0). When the payment scope was resolved, the two filters verify the call
separately, and each successful verify counts toward the daily limit on calls
the user set.

`ActionSummary.describe(HttpServletRequest, byte[] body)` receives the request
and the RAW body bytes, already cached — the filter wraps the request so your
controller still reads the same body. Return `null` to send no summary. The
attestation header is forwarded on every verify call whether or not a summary
is configured, so an agent retrying after a confirmation always spends its
attestation.

The refusal reaches the agent as a 403:

```json
{
  "error": "confirmation_required",
  "error_description": "This action requires a fresh human confirmation. Give the confirmation link to the user, then retry with the X-AgentAdmit-Action-Attestation header.",
  "confirmation": {
    "action_session_id": "asess_abc",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_abc",
    "expires_at": "2026-09-02T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  },
  "attestation_status": "action_mismatch"
}
```

Building your own gate? `IntrospectionClient.verify` throws
`AgentAdmitException.ConfirmationRequiredDenial` — an `ActiveErrorDenial`, so
existing fail-closed handling keeps working — carrying the typed
`ActionConfirmation` and `getAttestationStatus()` (`already_consumed`,
`action_mismatch`, `expired`, `not_confirmed`). A malformed `confirmation`
block never becomes an allow: it is refused as a generic 403 with no block.

If an attestation replay is refused with `attestation_status:
"already_consumed"`, `ConfirmationRequiredDenial.getConsumedReceipt()` may
carry the typed `ActionConfirmation.ConsumedReceipt` diagnostic naming the
earlier audit row that consumed it. This is response-loss recovery evidence for
the agent or human. It is not a fresh authorization and must not make the app
execute the action again.

**The user can decline.** If the user taps Decline on the hosted page, the
hosted service answers the agent's retry with `confirmation_declined` and
holds that answer until `declined.hold_until`; no new ceremony is staged and
the user is not notified again. The filter writes a 403 with the strictly
typed `declined` block (`action_session_id`, `declined_at`, `hold_until`,
`scope`, plus nullable `method`, `endpoint`, `request_digest`, `summary`) and
`renewal`; `IntrospectionClient.verify` throws
`AgentAdmitException.ConfirmationDeclinedDenial` (an `ActiveErrorDenial`)
carrying the typed `ActionDecline` and `getAttestationStatus()`. Agents should
relay the decline to the user and not retry unless the user asks; only the
user can lift a decline, and after the hold ends a retry stages a fresh
confirmation. A malformed `declined` block is refused as a generic 403 with no
block.

When a call IS accepted because a confirmation was spent, the consumed
ceremony is surfaced as the `agentadmit.actionConfirmation` request attribute
and on `IntrospectionResult.actionConfirmation()`, typed
`ActionConfirmation.Consumed`, and only when the hosted block is strictly a
string session id with `consumed: true`. An app running its own transaction
step-up can treat it as that confirmation instead of asking the human twice.

Notes:

- The summary is yours. AgentAdmit shows it as the headline of the confirmation
  page and the signature commits to it as sent; it does not verify the description
  against the request.
- A confirmation covers exactly one call. A retry whose route, method, summary
  or body digest differs, as sent, is refused again with
  `attestation_status: "action_mismatch"`. A call that sent no digest is
  confirmed without its body. `AgentAdmitFilter` sends
  the digest of a non-empty body on a route with a summary or money option; a
  call of your own passes it on both calls
  (`VerifyTelemetry.requestDigestFor(rawBytes)`).
- Confirmation only applies when the call declares the exercised scope, which
  the auto-configured `RequiredScopeResolver` does for `@RequireScope` routes.
- Pointing `agentadmit.api-url` at a staging service or local rig now derives
  the verify URL too, unless you set `agentadmit.verify-url` explicitly.

### Confirm each time: amount, currency and payee

Since 2.1.0. When a confirm-each-time call moves money, give the filter the
amount, its currency and the payee with `withActionMoney`, next to the action summary. The
SDK sends them as `action_amount`, `action_currency` and `action_payee` on the
verify call. The hosted page shows them in a block of their own above your
summary, under the caption "Amount and payee as reported by {your app}.", and
the amount, currency and payee the person approved are part of what their
passkey signs. Name the scopes of the routes that move money with
`forScopes`: the filter reads the route's scope from the Spring MVC handler
mapping before it touches the body, and on every other route it leaves the
body, the form parameters and the callbacks alone. The body limit and read
checks below are new in 2.1.0 on every filter with an action summary or an
action money option.

This bean replaces the summary-only filter above: register one verifying
filter per route, or both filters verify the same call and the first can use
up the confirmation before the second sees it. Because it replaces that
filter, it has to keep doing that filter's work for your other
confirm-each-time routes. Put every scope whose route needs a summary and a
digest into `forScopes`, not only the scopes that move money: a route whose
scope is not in the set is verified without a digest and without a summary.
The example covers two routes, one that pays an invoice and one that deletes
records; only the first moves money. Keep the consent filter of the section
above in front, with both paths in its URL patterns (`/api/payments` and
`/api/records/delete`).

The filter resolves the route's scope before your callbacks run, and
sets it on the request as `AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE`, so a
callback tells the routes apart by scope, without comparing paths.

The example reads the body with Jackson 2 (`com.fasterxml.jackson.databind`,
the mapper of a Spring Boot 3.5 app). The Jackson 3 form for a Spring Boot 4
app follows it.

```java
@Bean
AgentAdmitFilter confirmEachTimeFilter(AgentAdmitConfig config,
                                       IntrospectionClient introspectionClient,
                                       RequiredScopeResolver scopeResolver,
                                       ObjectMapper mapper) {
    return new AgentAdmitFilter(config, introspectionClient, scopeResolver,
        AgentAdmitFilter.Options.withActionSummary((request, body) -> {
                // One summary per protected route, chosen by the route's scope.
                if ("delete:records".equals(
                        request.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))) {
                    return "Delete the selected records";
                }
                try {
                    // The label names the invoice this request pays.
                    return "Pay invoice " + mapper.readTree(body).path("invoice_number").asText();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            })
            .withActionMoney((request, body) -> {
                // Deleting records moves no money: null sends none.
                if (!"write:payments".equals(
                        request.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))) {
                    return null;
                }
                try {
                    JsonNode p = mapper.readTree(body);
                    // "50.00", "USD", and an optional "Alex Rivera". textValue()
                    // is null for a number, so a JSON number fails the call
                    // instead of being rounded into a string.
                    JsonNode payee = p.path("payee_name");
                    if (!payee.isMissingNode() && !payee.isNull() && !payee.isTextual()) {
                        // A payee given in another type fails the call
                        // instead of vanishing from the confirmation.
                        throw new IllegalArgumentException("payee_name must be a string");
                    }
                    return ActionMoney.of(p.path("amount_text").textValue(),
                        p.path("currency").textValue(), payee.textValue());
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            })
            // Only routes whose @RequireScope is one of these are read.
            .forScopes(Set.of("write:payments", "delete:records")));
}

@PostMapping("/api/payments")
@RequireScope("write:payments")
public Payment pay(@RequestBody PaymentRequest request) { ... }

@PostMapping("/api/records/delete")
@RequireScope("delete:records")
public void deleteRecords(@RequestBody DeleteRequest request) { ... }
```

With Jackson 3 (`tools.jackson.databind`, the default mapper of a Spring Boot
4 app), `readTree` throws the unchecked `JacksonException`, so the two
`try`/`catch (IOException)` blocks above do not compile there: leave them
out. `textValue()` is deprecated in Jackson 3 and throws for a missing field,
so read the values with `stringValue()` and test the optional payee first.
The two callbacks become:

```java
// Jackson 3: tools.jackson.databind.JsonNode and ObjectMapper.
AgentAdmitFilter.Options.withActionSummary((request, body) -> {
        if ("delete:records".equals(
                request.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))) {
            return "Delete the selected records";
        }
        return "Pay invoice " + mapper.readTree(body).path("invoice_number").asString();
    })
    .withActionMoney((request, body) -> {
        if (!"write:payments".equals(
                request.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))) {
            return null;
        }
        JsonNode p = mapper.readTree(body);
        JsonNode payee = p.path("payee_name");
        // stringValue() throws for a number and for a missing field, which
        // fails the call; a missing or null payee sends none.
        return ActionMoney.of(p.path("amount_text").stringValue(),
            p.path("currency").stringValue(),
            payee.isMissingNode() || payee.isNull() ? null : payee.stringValue());
    })
    .forScopes(Set.of("write:payments", "delete:records"));
```

- `AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE` holds the scope the
  `RequiredScopeResolver` returned for the route, exactly as returned, and it
  is the value `forScopes` was decided on. The filter sets or removes it on
  every pass over a request with an AgentAdmit token. It says which route
  this is, not that the call was verified. A summary callback that throws is
  left out of the verify call and the call goes on; a money callback that
  throws fails the call (below).

- `forScopes` decides by the scope of the handler the request dispatches to,
  so every spelling of a path that reaches the same handler (a matrix
  parameter such as `/api/payments;v=1`, an encoded character) is read the
  same way. A route whose scope cannot be resolved is outside the set and is
  verified without a digest, summary or money. `forScopes` needs a
  `RequiredScopeResolver` (Spring Boot auto-configuration wires one); without
  one the filter's constructor throws. An empty set is refused. If the lookup
  before dispatch fails and the request still reaches a handler whose
  `@RequireScope` is in the set, `@RequireScope` answers HTTP 500
  `server_error` to a token that holds the scope (403 `insufficient_scope` to
  one that does not) and the handler does not run. The same check runs, with or
  without `forScopes`, on every call whose verify carried an amount: the
  handler runs only when its `@RequireScope` is the scope that verify
  declared. A scope the resolver returns that is longer than 120 characters
  is cut to 120 for the verify call (a call that gives money on such a route
  is refused before verify) and is not recorded as the declared scope, so a
  handler that needs the match is refused. With `forScopes`, a call whose
  resolved scope is longer than 120 characters and whose first 120 characters
  are exactly a scope in the set is refused before verify (HTTP 500
  `server_error`): cut to 120 it would be sent as that scope.
- With `forScopes` the scope is resolved before the body is read, so a custom
  `RequiredScopeResolver` must not read the request body there. On a filter
  with a summary or money option and no `forScopes`, the resolver runs after
  the body is cached, as in 2.0, and may read it.
- Without `forScopes` the options apply on every request with an AgentAdmit
  token, as in 2.0: your providers then return `null` for routes that are not
  payments. The filter reads the raw body and replays it as a stream and a
  reader only, so a form or multipart route under such a filter can lose its
  `getParameter` and `getParts` values. Use `forScopes` when the filter sits
  in front of form or multipart routes.
In these notes "verify" is this filter's own verify call. The consent gate in
front has verified the token once before it, without the scope.

- Each value is a string in one accepted form, and the SDK sends it exactly
  as you give it: nothing is trimmed, re-cased, rounded or converted. The
  currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has
  exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY,
  `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters.
  Pass `null` as the payee when there is none. The App Owner Guide ("Amount,
  currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400,
  `error` `invalid_request` and a non-empty `invalid_fields` list, for example
  `{"error": "invalid_request", "invalid_fields": ["action_amount"], "error_description": "..."}`.
  `IntrospectionClient.verify` throws
  `AgentAdmitException.ActionFieldsRejectedError` (`getInvalidFields()`,
  `getDescription()`; it is an `AgentAdmitException`, so existing catch blocks
  still catch it), and the filter answers the agent with HTTP 500
  `server_error` naming the field: it is your app's value, not the agent's
  token. This filter runs before your controller's validation. To answer your own
  400 for a badly written amount, check it in a filter between the consent
  filter and this one that refuses a body over your limit, checks a copy, and
  passes on an `HttpServletRequestWrapper` whose `getInputStream()` and `getReader()`
  give exactly the whole body it read.
- Return `null` for an action without money. An exception from your provider,
  including the `IllegalArgumentException` that `ActionMoney` throws for a
  `null` or empty amount or currency or a string holding a lone surrogate, or
  a body the SDK could not read, fails the call: the filter answers HTTP 500
  `server_error` with a fixed sentence, nothing is sent to verify and your
  handler does not run. Unlike a summary, the money is not left out silently.
  The log line names the exception class only, not its message; your
  exception is on the request attribute
  `AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE` (an
  `ActionMoneyOptionError`, `getAppError()`) for your own error handling.
- A route that gives money must declare the scope it enforces, which the
  auto-configured `RequiredScopeResolver` does for `@RequireScope` routes. When
  your money provider returns an amount and the scope cannot be resolved, the
  filter answers HTTP 500 `server_error` and sends nothing, so the payment is
  not verified without the scope that decides whether it needs a
  confirmation. With `forScopes`, a route whose scope cannot be resolved is
  outside the set: the provider is not asked, the call is verified without
  the action fields, and `@RequireScope` refuses a handler whose scope is in
  the set, as described above.
- The filter reads the request body once (replayed for your controller) and
  sends its `sha256:` digest, as the action summary does. Each callback gets
  its own copy of the body bytes, so nothing a callback does to them changes
  the digest or what your controller reads.
- On a filter with an action summary or an action money option the SDK reads
  the body before the agent's token is checked (its digest goes on the verify
  call), so on a request that carries an AgentAdmit token it accepts a body of
  at most `maxBodyBytes` (default `DEFAULT_MAX_ACTION_BODY_BYTES`, 10 MiB, the
  same limit as the Go SDK). A declared `Content-Length` over the limit is
  refused unread; a body of unknown length is read up to the limit plus one
  byte. With `forScopes` this applies on the routes in the set only: on the
  others the body is not read. A request without an AgentAdmit token passes through unread and unlimited, as
  before. For a larger body the filter answers HTTP 413 `request_too_large`, no
  callback is called and your controller does not run. This limit is new in
  2.1.0 and applies to summary-only filters too; use
  `.withMaxBodyBytes(bytes)` on a filter whose routes take larger bodies.
- A body that cannot be read in full on such a filter (a dropped connection,
  a body shorter than its `Content-Length`, or a stream a filter ahead of this
  one already read) is not passed on as if it were whole: with only a summary
  it is HTTP 400 `invalid_request`, with a money option it is the HTTP 500
  above. Nothing is sent to verify and your controller does not run. Register
  this filter ahead of anything that reads the body and does not hand on the
  same bytes: a body read earlier and of unknown length cannot be told from an empty one.
- Direct callers pass the money on
  `VerifyTelemetry.forRequest(request, scope, digest, summary, money)` or the
  eight-argument `VerifyTelemetry` constructor. With money, the scope must be
  given, non-blank and at most 120 characters, or the constructor throws
  `IllegalArgumentException` before any request.
- On the retry, give the same three values: a retry whose values differ is
  refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks (`amount()`, `currency()`,
  `payee()` on `ActionConfirmation` and `ActionDecline`) carry the three
  members when the action has them, and are unchanged when it has none.
- **The amount is the one you report.** AgentAdmit does not see the request
  itself, and the fields decide nothing: whether a call needs a confirmation
  is still the mark on the scope, and AgentAdmit sets no limit on the amount.
  Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation link handed to an agent can only ask a passkey that is
already on file to sign. When the user has no passkey for your app yet, the
refusal says so: `confirmation.enrollment_required` is `true`, and the 403
body tells the agent that the link alone cannot be used and that the user
should open the request from inside your app. `false` means a passkey is on
file and the link works as before. The key is left out when the hosted
service did not state it. On the typed copy it is
`ActionConfirmation.enrollmentRequired()`, a nullable `Boolean` (`null` when
not stated; only a JSON boolean is kept, nothing is coerced). The previous
eight-argument `ActionConfirmation` constructor still works.

Your app then opens the request for its signed-in user with
`TokensClient.createOwnerLink`. The user creates a passkey and confirms on the
page it opens; on a computer that page can show a QR code to continue on the
user's phone.

```java
// Inside a route your signed-in user calls, not an agent-facing route.
@PostMapping("/account/pending-confirmations/{actionSessionId}/open")
public ResponseEntity<Void> open(@PathVariable String actionSessionId, Principal user) {
    try {
        OwnerLink link = tokensClient.createOwnerLink(actionSessionId, user.getName());
        return ResponseEntity.status(303).location(URI.create(link.ownerSessionUrl())).build();
    } catch (AgentAdmitException.ApiError e) {
        return ResponseEntity.status(e.getStatusCode()).build(); // 404, 409, 410, ...
    }
}
```

Two rules:

- Call it only from a route your signed-in human uses, and pass that user's
  own id. The hosted service answers 404 when the request belongs to a
  different user than the one you name.
- Do not return `ownerSessionUrl()` to an agent, and do not log it. Send it to
  the signed-in user's browser only. The SDK logs this call's path and status
  only, and `OwnerLink.toString()` leaves the URL out.

The result is an `OwnerLink` record (`actionSessionId`, `ownerSessionUrl`,
`enrollmentRequired`, `enrollmentReason` of `no_passkey` or
`no_eligible_authenticator` when enrollment is required, `expiresAt`). An id
that is not an `asess_` id of at least 20 characters, or an empty user id or
one longer than 255 characters, throws `IllegalArgumentException` before any
request is made. Hosted errors (401 `invalid_api_key`, 403
`api_key_not_app_linked`, 404 `not_found`, 409 `already_consumed` or
`already_verified`, 410 `session_expired`, 429, 5xx) throw
`AgentAdmitException.ApiError` with `getStatusCode()` and `getErrorCode()`,
and are not retried. A network failure, or a 2xx body without a string
`owner_session_url` and a boolean `enrollment_required`, throws
`AgentAdmitException` with status 502. Calling it again for the same request
is safe: a new link replaces the previous one.

When your app removes a user's passkeys through the API, AgentAdmit sends an
`agentadmit.passkey_removed` webhook event (it carries `removal_id` and,
under `data`, `app_user_id`, `credential_ids`, `removed`, `remaining`,
`wait_sec`, `removed_at`, `reenrollment_not_before` and `removed_by`); verify
it with the
same `Webhooks.verifySignature` helper as every other event.

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The Java SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter  --  no changes needed in your filter or aspect code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2× | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0–500 ms | Random addition to each delay |
| Max retries | **3** | Configurable |

The SDK also respects the `Retry-After` response header  --  if present, it overrides the computed backoff delay.

### Configuring max retries

In `application.yml`:

```yaml
agentadmit:
  max-retries: 5  # default: 3
```

### Handling exhausted retries

When all retries are exhausted, `IntrospectionClient.verify()` throws `AgentAdmitException.RateLimitError`:

```java
try {
    IntrospectionResult result = introspectionClient.verify(token);
} catch (AgentAdmitException.RateLimitError e) {
    response.setStatus(429);
    if (e.getRetryAfter() >= 0) {
        response.setHeader("Retry-After", String.valueOf((int) e.getRetryAfter()));
    }
    // e.getLimit(), e.getRemaining(), e.getReset()
}
```

`RateLimitError` methods:
- `getRetryAfter()`  --  seconds from `Retry-After` header (-1 if absent)
- `getLimit()`  --  `X-RateLimit-Limit` header value (-1 if absent)
- `getRemaining()`  --  `X-RateLimit-Remaining` header value (-1 if absent)
- `getReset()`  --  `X-RateLimit-Reset` Unix timestamp (-1 if absent)

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide


## Data Collection & Privacy

The AgentAdmit Java SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request  --  this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (create, revoke) via the AgentAdmit hosted service

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own  --  each introspection request sends the opaque access token and your API key, plus what the SDK reads from the request (endpoint path, method, a digest of the body when a filter has an action summary or an action money option) and the values your app chooses to give it: the action summary text (trimmed and cut to at most 200 UTF-16 code units, the unit the hosted limit is counted in; many emoji count as two) and the action money amount, currency and payee (sent unchanged), both of which can name a person
- Does not perform passive background telemetry or analytics  --  network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, or your own code calls one of the SDK's clients
- Does not maintain its own persistent storage -- connection state and audit log are managed by the AgentAdmit hosted service

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both test and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Security Alerts

Inject `AlertsClient` into your Spring service and monitor suspicious agent activity.

```java
@Autowired
private AlertsClient alertsClient;
```

Six alert type constants: `ALERT_TYPE_VOLUME_SPIKE`, `ALERT_TYPE_FAILED_SCOPE_ATTEMPTS`, `ALERT_TYPE_BURST_PATTERN`, `ALERT_TYPE_STALE_REACTIVATION`, `ALERT_TYPE_NEW_SCOPE_USAGE`, `ALERT_TYPE_REVOKED_CONNECTION_ATTEMPT`. The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure Alert Thresholds

```java
Map<String, Object> result = alertsClient.configureAlerts(
    AlertsClient.ConfigureAlertsRequest.builder()
        .appId("app_abc123")
        .alertType(AlertsClient.ALERT_TYPE_VOLUME_SPIKE)
        .enabled(true)
        .thresholdValue(3.0)
        .thresholdWindowMinutes(60)
        .killSwitchEnabled(true)
        .killSwitchThresholdValue(10.0)
        .build()
);
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `killSwitchThresholdValue` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. The client throws an `AgentAdmitException` with the status and writes the code to the log. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Alert Events

```java
Map<String, Object> events = alertsClient.listAlerts("app_abc123", null, AlertsClient.ALERT_TYPE_VOLUME_SPIKE);
```

### Get Current Config

```java
Map<String, Object> config = alertsClient.getAlertConfig("app_abc123");
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data  --  you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts**  --  Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery**  --  Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_…` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature against the raw request body before trusting the payload:

  ```java
  @PostMapping("/agentadmit/alerts")
  public ResponseEntity<Void> alerts(@RequestBody byte[] payload,
                                     @RequestHeader("X-AgentAdmit-Signature") String signature) {
      try {
          Webhooks.verifySignature(payload, signature, webhookSecret); // whsec_…
      } catch (AgentAdmitException e) {
          return ResponseEntity.badRequest().build();
      }
      // payload is authentic  --  parse and handle the alert
      return ResponseEntity.ok().build();
  }
  ```

  The header format is `t=<unix_ts>,v1=<hex>`  --  an HMAC-SHA256 of `{t}.{rawBody}` keyed with your signing secret. Verification compares in constant time and rejects timestamps more than 5 minutes off (replay protection).
- **React SDK**  --  Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.

### Issuing & Exchanging Tokens

```java
// duration is tri-state: omit both duration calls → AgentAdmit default (30 days);
// .durationUntilRevoked() → until the user revokes; .durationSeconds(n) → explicit.
Map<String, Object> issued = tokensClient
    .issueToken("user_42", List.of("read:orders"))
    .role("user")
    .durationUntilRevoked()
    .send();
String connectionToken = (String) issued.get("token"); // ag_ct_…

// Agent side  --  no API key needed; the connection token is the credential.
Map<String, Object> granted = tokensClient.exchange(connectionToken, "MyAssistant", null);

// Revoke when the user disconnects the agent.
tokensClient.revoke((String) granted.get("connection_id"), "user_requested");
```
