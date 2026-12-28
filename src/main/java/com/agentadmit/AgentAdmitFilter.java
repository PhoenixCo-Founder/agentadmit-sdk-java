package com.agentadmit;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Servlet filter that intercepts requests with ag_at_ tokens
 * and validates them via introspection.
 *
 * <p>Where this filter sits in the AgentAdmit flow:
 * <ol>
 *   <li><b>Issue</b> — your backend mints a connection token for a signed-in
 *       user via {@link TokensClient#issueToken(String, java.util.List)}
 *       (duration is tri-state: default 30 days, {@code durationUntilRevoked()},
 *       or explicit seconds). The returned {@code token} ({@code ag_ct_…}) is
 *       handed to the user's agent. It is single-use and short-lived.</li>
 *   <li><b>Exchange</b> — the agent swaps it for an access token via
 *       {@link TokensClient#exchange(String, String, String)} (no API key —
 *       the connection token itself is the credential). The result is an
 *       {@code ag_at_…} access token.</li>
 *   <li><b>Verify</b> — the agent calls your API with
 *       {@code Authorization: Bearer ag_at_…}; THIS filter introspects every
 *       such request through {@link IntrospectionClient} (the billed call)
 *       and exposes the validated identity as request attributes.</li>
 *   <li><b>Revoke</b> — when the user disconnects the agent, call
 *       {@link TokensClient#revoke(String, String)}; subsequent requests on
 *       that connection fail introspection with {@code connection_revoked}.</li>
 * </ol>
 *
 * <p>Sets request attributes for downstream use:
 *   agentadmit.authType  — "agent" or null
 *   agentadmit.userId    — validated user ID
 *   agentadmit.scopes    — granted scopes
 *   agentadmit.connectionId — connection identifier
 *   agentadmit.agentLabel   — agent display name
 *   agentadmit.presence     -- {@link Presence} fact for the connection (null when absent)
 *   agentadmit.actionConfirmation -- {@link ActionConfirmation.Consumed} when the
 *       hosted service spent a confirm-each-time confirmation to allow this call
 *   agentadmit.auditRowId -- hosted audit row id for the successful verify call
 *
 * <p><b>Confirm-each-time (1.11.0).</b> The agent's
 * {@value VerifyTelemetry#ACTION_ATTESTATION_HEADER} header is forwarded on
 * every verify call whenever it is present. Configure
 * {@link Options#actionSummary()} on a route group whose scopes are marked
 * {@code confirm_each_time} and the filter also digests the raw request body
 * (still readable by your controller) and sends your plain-language summary,
 * so the hosted confirmation page can commit to the exact action.
 */
@Component
public class AgentAdmitFilter implements Filter {

    private static final Logger logger = LoggerFactory.getLogger(AgentAdmitFilter.class);

    /**
     * Describes THIS action in plain language for the human who has to
     * confirm it ("Pay Alex $50"), for confirm-each-time routes (1.11.0).
     *
     * <p>Receives the inbound request and the RAW request body bytes, already
     * cached — reading them here does not consume the body your controller
     * will read. Return {@code null} or a blank string to send no summary;
     * the value is trimmed and capped at
     * {@value VerifyTelemetry#MAX_ACTION_SUMMARY_LENGTH} characters.
     *
     * <p>The summary is yours: AgentAdmit shows it as the headline of the
     * confirmation page and commits to the text the human saw. It does not
     * verify the text against the request.
     */
    @FunctionalInterface
    public interface ActionSummary {
        /**
         * Describe the action this request performs.
         *
         * @param request the inbound request
         * @param body    the raw request body bytes (empty for a bodyless request)
         * @return the description for the human, or {@code null} for none
         */
        String describe(HttpServletRequest request, byte[] body);
    }

    /**
     * Filter options. All fields are optional; {@link #defaults()} yields the
     * filter's pre-1.11.0 behavior exactly.
     *
     * @param actionSummary describes the action for the human on a
     *        confirm-each-time route. When set (or when {@code actionMoney} is
     *        set), the filter caches and digests the raw request body and
     *        sends {@code request_digest}, plus {@code action_summary} when
     *        the summary returns text, on the verify call. When neither is
     *        set, no digest is sent, but the agent's attestation header is
     *        forwarded either way.
     * @param reportOutcomeAfterResponse when true, the filter reports
     *        {@code executed} for response status codes below 400,
     *        {@code failed} for 400 to 499 and, since 2.1.0, {@code unknown}
     *        for 500 to 599 (a server error does not say whether the action
     *        happened), after the app response has completed normally.
     *        Aborted/missing responses are never reported, and reporting
     *        failures are logged as warnings without replacing the app
     *        response. The status is the one the response has when the chain
     *        behind this filter returns; what a filter in front of it makes
     *        of the response afterwards is not seen. 2.1.0: behind a
     *        {@link CallerConsentFilter} that verified the same call there is
     *        one report, by the first of the two that asks for it. When the request reports
     *        {@code isAsyncStarted()} as the chain returns (the handler
     *        started asynchronous processing), or a Spring MVC asynchronous
     *        result is waiting for its dispatch, the status is not final and
     *        nothing is reported for that call; the app reports it with
     *        {@link IntrospectionClient#reportOutcome} and the
     *        {@code agentadmit.auditRowId} request attribute.
     * @param actionMoney 2.1.0: reads the amount, currency and payee of the
     *        action. Money needs the scope the route enforces: a call with
     *        money and no resolvable scope is refused (HTTP 500).
     * @param maxBodyBytes 2.1.0: the largest body buffered on a route the
     *        summary or money option applies to. A declared
     *        {@code Content-Length} over it is refused unread; a body of
     *        unknown length is read up to the limit plus one byte of
     *        look-ahead.
     * @param bodyScopes 2.1.0: the scopes whose routes the summary and money
     *        options apply to, or {@code null} for every route with an
     *        AgentAdmit token. When set, the filter resolves the route's scope
     *        through the {@link RequiredScopeResolver} (the Spring MVC handler
     *        mapping, so every spelling of a path that dispatches to the same
     *        handler resolves the same scope) BEFORE it touches the body; on
     *        any other route the body, the form parameters and the callbacks
     *        are left alone and the call is verified as with
     *        {@link #defaults()}.
     */
    public record Options(ActionSummary actionSummary, boolean reportOutcomeAfterResponse,
                          ActionMoney.Provider actionMoney, long maxBodyBytes,
                          java.util.Set<String> bodyScopes) {

        /**
         * Canonical constructor; a {@code maxBodyBytes} of zero or less means
         * {@link AgentAdmitFilter#DEFAULT_MAX_ACTION_BODY_BYTES}, and a value
         * above {@link AgentAdmitFilter#MAX_SETTABLE_BODY_BYTES} is capped there
         * (a Java byte array cannot hold more).
         *
         * @param actionSummary              describes the action for the human, or {@code null}
         * @param reportOutcomeAfterResponse report the observed outcome after the response
         * @param actionMoney                2.1.0: reads the amount, currency and payee of
         *                                   this action, or {@code null} for none
         * @param maxBodyBytes               2.1.0: the largest request body the filter
         *                                   buffers on a route with a summary or money option
         */
        public Options {
            if (maxBodyBytes <= 0) maxBodyBytes = DEFAULT_MAX_ACTION_BODY_BYTES;
            if (maxBodyBytes > MAX_SETTABLE_BODY_BYTES) maxBodyBytes = MAX_SETTABLE_BODY_BYTES;
            if (bodyScopes != null) {
                // Set.copyOf refuses null elements; an empty set would apply
                // the options nowhere, which is never what a caller means.
                bodyScopes = java.util.Set.copyOf(bodyScopes);
                if (bodyScopes.isEmpty()) {
                    throw new IllegalArgumentException("bodyScopes must name at least one scope, or be null for every route");
                }
                for (String scope : bodyScopes) {
                    if (scope.isBlank()) throw new IllegalArgumentException("bodyScopes holds a blank scope");
                    if (scope.length() > VerifyTelemetry.MAX_SCOPE_USED_LENGTH) {
                        throw new IllegalArgumentException("bodyScopes holds a scope longer than "
                            + VerifyTelemetry.MAX_SCOPE_USED_LENGTH + " characters");
                    }
                }
            }
        }

        /**
         * Constructor with the argument list of the first 2.1.0 builds: the
         * options apply on every route with an AgentAdmit token.
         *
         * @param actionSummary              describes the action for the human, or {@code null}
         * @param reportOutcomeAfterResponse report the observed outcome after the response
         * @param actionMoney                reads the money of the action, or {@code null}
         * @param maxBodyBytes               the largest body buffered; zero or less = the default
         */
        public Options(ActionSummary actionSummary, boolean reportOutcomeAfterResponse,
                       ActionMoney.Provider actionMoney, long maxBodyBytes) {
            this(actionSummary, reportOutcomeAfterResponse, actionMoney, maxBodyBytes, null);
        }

        /**
         * Constructor with the 1.13.0 argument list: no money option, the
         * default body limit.
         *
         * @param actionSummary              describes the action for the human
         * @param reportOutcomeAfterResponse report the observed outcome after the response
         */
        public Options(ActionSummary actionSummary, boolean reportOutcomeAfterResponse) {
            this(actionSummary, reportOutcomeAfterResponse, null, 0, null);
        }

        /**
         * 2.1.0: these options plus the money of this action, sent as
         * {@code action_amount}, {@code action_currency} and
         * {@code action_payee} on the verify call, exactly as the provider
         * gives them.
         *
         * @param provider reads the money of the request, or {@code null} for none
         * @return a copy carrying the provider
         */
        public Options withActionMoney(ActionMoney.Provider provider) {
            return new Options(actionSummary, reportOutcomeAfterResponse, provider, maxBodyBytes, bodyScopes);
        }

        /**
         * 2.1.0: these options with another body limit for routes with a
         * summary or money option.
         *
         * @param bytes the largest request body buffered; zero or less = the default
         * @return a copy carrying the limit
         */
        public Options withMaxBodyBytes(long bytes) {
            return new Options(actionSummary, reportOutcomeAfterResponse, actionMoney, bytes, bodyScopes);
        }

        /**
         * 2.1.0: these options, applied only on routes whose resolved scope is
         * one of {@code scopes}. The filter decides from the scope BEFORE it
         * reads the body, so a route outside the set keeps its body, its form
         * parameters and its multipart parts untouched and is verified as
         * with {@link #defaults()}. Needs a {@link RequiredScopeResolver}
         * (Spring Boot auto-configuration wires one); a route whose scope
         * cannot be resolved is outside the set.
         *
         * @param scopes the scopes of the routes that take a summary or money
         * @return a copy carrying the scope set
         * @throws IllegalArgumentException when the set is empty or holds a blank scope
         * @throws NullPointerException when the set or one of its scopes is {@code null}
         */
        public Options forScopes(java.util.Set<String> scopes) {
            java.util.Objects.requireNonNull(scopes, "scopes");
            return new Options(actionSummary, reportOutcomeAfterResponse, actionMoney, maxBodyBytes, scopes);
        }

        /**
         * Backward-compatible constructor for callers that only configure an
         * action summary.
         *
         * @param actionSummary describes the action for the human
         */
        public Options(ActionSummary actionSummary) {
            this(actionSummary, false);
        }

        /** Options that change nothing: no body digest, no action summary.
         *
         * @return default options
         */
        public static Options defaults() {
            return new Options(null, false, null, 0, null);
        }

        /**
         * Options for a confirm-each-time route group.
         *
         * @param actionSummary describes the action for the human
         * @return options carrying the summary supplier
         */
        public static Options withActionSummary(ActionSummary actionSummary) {
            return new Options(actionSummary, false);
        }

        /**
         * Options that automatically report app-observed outcomes after the
         * downstream response completes.
         *
         * @return options enabling automatic outcome reporting
         */
        public static Options withOutcomeReporting() {
            return new Options(null, true);
        }

        /**
         * Options for a confirm-each-time route group that also reports the
         * observed app response outcome.
         *
         * @param actionSummary describes the action for the human
         * @return options carrying the summary supplier and outcome reporting
         */
        public static Options withActionSummaryAndOutcomeReporting(ActionSummary actionSummary) {
            return new Options(actionSummary, true);
        }
    }

    /**
     * 2.1.0: the largest request body (10 MiB) the filter buffers on a route
     * with a summary or money option, unless
     * {@link Options#withMaxBodyBytes(long)} says otherwise. The same number
     * as the Go SDK, which took it from Go's net/http cap on a URL-encoded
     * form body. A declared {@code Content-Length} over it is answered 413
     * {@code request_too_large} before the body is read; a body of unknown
     * length is read up to the limit plus one byte of look-ahead, then
     * answered 413.
     */
    public static final long DEFAULT_MAX_ACTION_BODY_BYTES = 10L << 20;

    /**
     * 2.1.0: request attribute holding the
     * {@link AgentAdmitException.ActionMoneyOptionError} when the filter
     * refused a call because the action money could not be read (your
     * provider's exception on {@code getAppError()}). Server side only: it is
     * never written to the response.
     */
    public static final String ACTION_MONEY_ERROR_ATTRIBUTE = "agentadmit.actionMoneyError";

    /**
     * 2.1.0: request attribute holding the scope the filter declared as
     * {@code scope_used} on the verify call (absent when none was declared).
     * {@link ScopeEnforcementAspect} compares it with the handler's own scope
     * on a {@link Options#forScopes(java.util.Set)} filter.
     */
    public static final String DECLARED_SCOPE_ATTRIBUTE = "agentadmit.declaredScope";

    /**
     * 2.1.0: request attribute holding the scope set of a
     * {@link Options#forScopes(java.util.Set)} filter. When the handler that
     * runs enforces a scope in this set and the filter did not verify the call
     * with that same scope (the lookup before dispatch failed or resolved
     * another handler), {@link ScopeEnforcementAspect} refuses the call: its
     * amount and summary were never sent.
     */
    public static final String ACTION_BODY_SCOPES_ATTRIBUTE = "agentadmit.actionBodyScopes";

    /**
     * 2.1.0: request attribute set to {@code Boolean.TRUE} when this call's
     * verify carried an amount. {@link ScopeEnforcementAspect} then runs the
     * handler only when its own scope is the one declared on that verify, with
     * or without {@link Options#forScopes(java.util.Set)}.
     */
    public static final String ACTION_MONEY_SENT_ATTRIBUTE = "agentadmit.actionMoneySent";

    /**
     * Request attribute (2.1.0): the scope the {@link RequiredScopeResolver}
     * returned for this route, exactly as returned, set BEFORE the
     * {@link ActionSummary} and {@link ActionMoney.Provider} callbacks run so
     * they can tell one protected route from another without comparing
     * paths. It is the same value {@link Options#forScopes} was decided on.
     * Written or removed on every pass of the filter over a request with an
     * AgentAdmit token; absent when no resolver is configured or the lookup
     * found nothing. It says which route this is, not that the call was
     * verified.
     */
    public static final String ROUTE_SCOPE_ATTRIBUTE = "agentadmit.routeScope";

    /**
     * 2.1.0: the answer when a {@link Options#forScopes} filter resolves a
     * scope longer than the wire cap whose first
     * {@value VerifyTelemetry#MAX_SCOPE_USED_LENGTH} characters are a scope in
     * the set: shortened for the verify call it would be sent as that scope.
     */
    static final String SCOPE_TOO_LONG_MESSAGE =
        "The scope this route enforces is longer than 120 characters and cannot be sent unchanged.";

    /**
     * 2.1.0: the call the LAST accepted AgentAdmit verify on a request was
     * for: which filter, who (a digest of the token, never the token) and
     * what (method, request URI, query string). The filter is this filter
     * or a {@link CallerConsentFilter}: a record one filter wrote never
     * matches another. The scope is not part of it:
     * it is a function of that same request, and a resolver that reads the
     * body could not resolve it again once the body is consumed. One record
     * per request, under
     * {@link #VERIFIED_CALL_ATTRIBUTE}; every verifying pass of this filter
     * and of {@link CallerConsentFilter} removes it before it verifies, so it
     * never outlives the verification the shared {@code agentadmit.*}
     * attributes belong to.
     */
    private record VerifiedCall(Object filter, String tokenDigest, String method,
                                String requestUri, String queryString) { }

    /**
     * 2.1.0: request attribute holding the {@link VerifiedCall} of the last
     * accepted verify. Read only to decide whether an {@code ASYNC} dispatch
     * is Spring MVC rendering the result of that same call.
     */
    static final String VERIFIED_CALL_ATTRIBUTE = "agentadmit.verifiedCall";

    /**
     * 2.1.0: every request attribute a verification writes. A verifying pass
     * of this filter or of {@link CallerConsentFilter} removes them all
     * BEFORE its resolver, its callbacks and its verify call run, so neither
     * those nor code that runs after a refused pass (a forward that came
     * back refused) reads the confirmation, audit row, agent, scope or
     * consent verdict of an earlier verification of the same request as
     * this one's. ({@code agentadmit.consent} and
     * {@code agentadmit.callerClass} are {@link CallerConsentFilter}'s; this
     * filter removes them and writes them back only behind that filter, for
     * the same call. {@link CallerConsentFilter} publishes its own class AFTER it
     * has cleared.)
     */
    static final String[] VERIFICATION_ATTRIBUTES = {
        VERIFIED_CALL_ATTRIBUTE, ConsentedCall.ATTRIBUTE, ConsentedCall.FRONT_ATTRIBUTE,
        "agentadmit.authType", "agentadmit.userId", "agentadmit.scopes",
        "agentadmit.connectionId", "agentadmit.agentLabel", "agentadmit.presence",
        "agentadmit.actionConfirmation", "agentadmit.auditRowId",
        "agentadmit.designatedAgent", "agentadmit.agentReported",
        DECLARED_SCOPE_ATTRIBUTE, ACTION_BODY_SCOPES_ATTRIBUTE, ACTION_MONEY_SENT_ATTRIBUTE,
        ROUTE_SCOPE_ATTRIBUTE, ACTION_MONEY_ERROR_ATTRIBUTE,
        "agentadmit.consent", "agentadmit.callerClass",
    };

    /**
     * The three names of {@link #VERIFICATION_ATTRIBUTES} that
     * {@link CallerConsentFilter} also writes for a caller WITHOUT an agent
     * token (its decision for a human session or in-app AI). Every other
     * name is written for an agent call only.
     */
    private static final java.util.Set<String> NON_AGENT_DECISION_ATTRIBUTES =
        java.util.Set.of("agentadmit.authType", "agentadmit.consent", "agentadmit.callerClass");

    static void clearVerificationAttributes(HttpServletRequest request) {
        for (String name : VERIFICATION_ATTRIBUTES) {
            request.removeAttribute(name);
        }
    }

    /**
     * 2.1.0: true when the request holds anything an AGENT call left on it:
     * {@code agentadmit.authType} {@code agent}, the external-agent caller
     * class, or any attribute only an agent pass writes (accepted or
     * refused). A decision {@link CallerConsentFilter} made for a human
     * session or in-app AI is not agent state.
     */
    static boolean holdsAgentState(HttpServletRequest request) {
        if ("agent".equals(request.getAttribute("agentadmit.authType"))
                || CallerConsentFilter.CALLER_CLASS_EXTERNAL_AGENT.equals(
                    request.getAttribute("agentadmit.callerClass"))) {
            return true;
        }
        for (String name : VERIFICATION_ATTRIBUTES) {
            if (!NON_AGENT_DECISION_ATTRIBUTES.contains(name) && request.getAttribute(name) != null) {
                return true;
            }
        }
        return false;
    }

    /** 2.1.0: the answer when money is given on a route whose scope cannot be resolved. */
    static final String MONEY_WITHOUT_SCOPE_MESSAGE =
        "This route reports an amount, but the scope it enforces could not be determined.";

    /** The largest limit that can be set: a Java byte array holds a little under 2 GiB. */
    public static final long MAX_SETTABLE_BODY_BYTES = Integer.MAX_VALUE - 16L;

    private static final com.fasterxml.jackson.databind.ObjectMapper JSON =
        new com.fasterxml.jackson.databind.ObjectMapper();

    private final AgentAdmitConfig config;
    private final IntrospectionClient introspectionClient;
    private final RequiredScopeResolver scopeResolver;
    private final Options options;

    /**
     * Construct the filter with required dependencies. The verify call
     * declares {@code endpoint} and {@code method} audit telemetry from the
     * request; {@code scope_used} is omitted because no scope resolver is
     * configured (see {@link #AgentAdmitFilter(AgentAdmitConfig,
     * IntrospectionClient, RequiredScopeResolver)}).
     *
     * @param config               AgentAdmit configuration
     * @param introspectionClient  client used to verify tokens via hosted introspection
     */
    public AgentAdmitFilter(AgentAdmitConfig config, IntrospectionClient introspectionClient) {
        this(config, introspectionClient, null);
    }

    /**
     * Construct the filter with a scope resolver so the verify call can also
     * declare {@code scope_used} — the single scope the route enforces —
     * resolved BEFORE introspection runs. Spring Boot auto-configuration
     * wires a {@link HandlerMappingScopeResolver} that reads
     * {@link RequireScope} / {@link RequireScopeIfAgent} off the mapped
     * handler method.
     *
     * @param config               AgentAdmit configuration
     * @param introspectionClient  client used to verify tokens via hosted introspection
     * @param scopeResolver        resolves the enforced scope for a request, or
     *                             {@code null} to omit {@code scope_used}
     */
    @Autowired
    public AgentAdmitFilter(AgentAdmitConfig config, IntrospectionClient introspectionClient,
                            @Nullable RequiredScopeResolver scopeResolver) {
        this(config, introspectionClient, scopeResolver, null);
    }

    /**
     * Construct the filter with confirm-each-time options (1.11.0) in
     * addition to the scope resolver.
     *
     * @param config               AgentAdmit configuration
     * @param introspectionClient  client used to verify tokens via hosted introspection
     * @param scopeResolver        resolves the enforced scope for a request, or
     *                             {@code null} to omit {@code scope_used}
     * @param options              filter options; {@code null} means
     *                             {@link Options#defaults()}
     */
    public AgentAdmitFilter(AgentAdmitConfig config, IntrospectionClient introspectionClient,
                            @Nullable RequiredScopeResolver scopeResolver,
                            @Nullable Options options) {
        if (options != null && options.bodyScopes() != null && scopeResolver == null) {
            // 2.1.0: a scope set decides by the route's scope; without a
            // resolver no route would ever match and the options would
            // silently apply nowhere.
            throw new IllegalArgumentException(
                "Options.forScopes needs a RequiredScopeResolver to tell which routes are in the set");
        }
        this.config = config;
        this.introspectionClient = introspectionClient;
        this.scopeResolver = scopeResolver;
        this.options = options == null ? Options.defaults() : options;
    }

    /**
     * Intercept incoming requests. If the Authorization header carries an AgentAdmit
     * access token ({@code ag_at_} prefix), validate it via introspection and set
     * request attributes for downstream controllers. Invalid tokens receive an
     * immediate error response.
     *
     * <p><b>Dispatcher types (2.1.0).</b> Spring Boot registers a filter bean
     * for {@code REQUEST} dispatches only, so the filter runs once per
     * request. Registered for {@code ASYNC} too, the filter passes ONE kind
     * of {@code ASYNC} dispatch on without a verify call and without an
     * outcome report: the dispatch in which Spring MVC renders the result of
     * an asynchronous handler (its {@code WebAsyncManager} on the request
     * holds a concurrent result, so the handler method is not invoked again),
     * and only when the token, method, request URI and query string are
     * those of the call this same filter was the last to accept on the
     * request (or, behind a {@link CallerConsentFilter}, those of the call
     * both filters accepted). The resolver and the callbacks do not run on that pass (the
     * body they may read was consumed on the first one). A second verify there would find a confirm-each-time
     * confirmation already spent. Every other {@code ASYNC} dispatch (an
     * {@code AsyncContext.dispatch} of the app's own, another route or query,
     * a request another AgentAdmit filter verified in between, an app without
     * Spring MVC) and every {@code FORWARD}, {@code INCLUDE} and
     * {@code ERROR} dispatch is verified like a new call.
     *
     * <p><b>Scope resolver and the body (2.1.0).</b> With
     * {@link Options#forScopes} the scope is resolved BEFORE the body is
     * read, so the resolver must not read the request body. On a filter with
     * a summary or money option and no scope set, the body is cached first
     * and the resolver gets the replayable request, as before 2.1.0.
     *
     * <p><b>Request attributes (2.1.0).</b> A pass that verifies first
     * removes every {@code agentadmit.*} attribute an earlier verification
     * of the same request wrote, so its resolver and callbacks read none of
     * them and a refused pass leaves none behind. The result dispatch
     * described above verifies nothing and keeps them. A pass over a request
     * WITHOUT an AgentAdmit token (a forward that removed or swapped the
     * credential, a wrapper earlier in the chain that did) removes them too
     * when the request still holds anything of an agent call, so a
     * {@code @RequireScope} handler behind it answers 401 and does not run on
     * the earlier call's verification. A decision {@link CallerConsentFilter}
     * made for a human session or in-app AI is left in place: this filter
     * cannot tell one made earlier in the same dispatch from one made in an
     * earlier dispatch, and it decides nothing for a caller without a token.
     *
     * <p><b>Behind a {@link CallerConsentFilter} (2.1.0).</b> A call that
     * filter has just verified and permitted is not verified again here when
     * this filter would ask nothing new: a {@code REQUEST} dispatch, same
     * client, token, method, address and confirmation header, the same scope or none, and no
     * summary, digest or money of this filter's own. The attributes the
     * consent filter wrote are then what the handler reads. In every other
     * dispatch each filter verifies for itself. While the consent filter's
     * chain runs, a verify call of this filter's own for the same token asks
     * for consent before the scope too: an answer that refuses consent ends
     * the call with 403 {@code consent_not_granted}, one that names another
     * user with 401. For the same call the handler keeps reading the caller
     * class and the verdict the consent filter went by. The dispatch that renders the
     * asynchronous result of a call both filters accepted, on one verify call
     * or on two, is verified by neither.
     *
     * <p><b>Outcome reporting and async (2.1.0).</b> With outcome reporting
     * on, a call that will be reported goes down the chain in a request
     * wrapper that remembers a {@code startAsync}; nothing is reported for a
     * pass in which one was made, whatever {@code isAsyncStarted()} answers
     * when the chain returns.
     *
     * {@inheritDoc}
     */
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest httpReq = (HttpServletRequest) request;
        // 2.1.0: this invocation's own audit row, kept locally so a forward
        // through the filter again never reports against another pass's row.
        String ownAuditRowId = null;
        // 2.1.0: the wrapper THIS pass sends down the chain; it remembers a
        // startAsync made during the pass.
        AsyncTrackingHttpServletRequest tracking = null;
        // 2.1.0: the call of the consent filter in front, when this pass goes by it.
        ConsentedCall consented = null;
        // 2.1.0: the consent filter in front, for a verify call of this pass's own.
        ConsentedCall front = null;

        String token = agentTokenOf(httpReq, config);
        if (token != null) {

            // Confirm-each-time (1.11.0): on a route group with an action
            // summary, cache the body BEFORE reading it so the digest and the
            // downstream controller both see the same bytes. The wrapper is
            // what continues down the chain.
            //
            // 2.1.0: the body is bounded BEFORE it is buffered, and a body
            // that cannot be read whole fails the call locally: a digest of a
            // prefix, or money read from one, is never sent.
            //
            // 2.1.0: with a scope set (Options.forScopes) the route's scope is
            // resolved FIRST, from the handler mapping, and the body is read
            // only on a route in the set: every other route keeps its body
            // and form parameters as the container gives them.
            //
            // 2.1.0: the scope is resolved before the callbacks run; the
            // callbacks read that same value from ROUTE_SCOPE_ATTRIBUTE.
            // 2.1.0: Spring MVC dispatching the asynchronous result of the
            // call this filter was the last to accept on this request. The
            // handler method is not invoked again on that dispatch, and a
            // second verify could refuse a finished call (a confirm-each-time
            // confirmation is single-use), so it is passed on as it is: no
            // verify, no body read, no report. Decided before the body is
            // touched and without the resolver: the body was read on the
            // first pass, and a resolver may need it.
            if (isResultDispatchOfAcceptedCall(this, httpReq, token)) {
                chain.doFilter(request, response);
                return;
            }
            // Every other pass verifies, and the request holds nothing of an
            // earlier verification from here on: no acceptance, and no
            // confirmation, audit row, agent or scope attribute for this
            // pass's resolver and callbacks to read, or to survive a refusal
            // of this pass.
            //
            // 2.1.0: a call the consent filter in front has just verified is
            // looked up before the removal and put back below, when this pass
            // would ask the hosted service nothing new.
            consented = ConsentedCall.of(httpReq, introspectionClient, token);
            front = ConsentedCall.inFrontOf(httpReq, token);
            clearVerificationAttributes(httpReq);
            // The call as the container handed it over (the wrapper below
            // changes none of these values).
            final HttpServletRequest original = httpReq;

            boolean bodyRoute = options.actionSummary() != null || options.actionMoney() != null;
            byte[] body = null;
            final String scopeUsed;
            if (bodyRoute && options.bodyScopes() == null) {
                // No scope set: the options apply on every route, so the body
                // is cached FIRST and the resolver gets the replayable
                // request, as before 2.1.0 (a resolver that reads the body
                // to tell operations apart keeps working).
                CachedBodyHttpServletRequest cached = cacheBody(httpReq, (HttpServletResponse) response);
                if (cached == null) return;
                httpReq = cached;
                tracking = cached;
                request = cached;
                body = cached.cachedBody();
                scopeUsed = resolveScopeUsed(httpReq);
                setOrRemove(httpReq, ROUTE_SCOPE_ATTRIBUTE, scopeUsed);
            } else {
                scopeUsed = resolveScopeUsed(httpReq);
                setOrRemove(httpReq, ROUTE_SCOPE_ATTRIBUTE, scopeUsed);

                // With a scope set, a resolved scope longer than the wire cap
                // whose first 120 characters are exactly a scope in the set
                // would be SENT as that scope, without the summary or money
                // of its route. Refused here, before any hosted call.
                if (options.bodyScopes() != null && scopeUsed != null
                        && scopeUsed.length() > VerifyTelemetry.MAX_SCOPE_USED_LENGTH
                        && options.bodyScopes().contains(
                            scopeUsed.substring(0, VerifyTelemetry.MAX_SCOPE_USED_LENGTH))) {
                    logger.warn("AgentAdmit: the route's scope is longer than {} characters and its first {} are a forScopes scope; call refused",
                        VerifyTelemetry.MAX_SCOPE_USED_LENGTH, VerifyTelemetry.MAX_SCOPE_USED_LENGTH);
                    writeError((HttpServletResponse) response, 500, "server_error", SCOPE_TOO_LONG_MESSAGE);
                    return;
                }

                if (bodyRoute) {
                    bodyRoute = scopeUsed != null && options.bodyScopes().contains(scopeUsed);
                }
                if (bodyRoute) {
                    CachedBodyHttpServletRequest cached = cacheBody(httpReq, (HttpServletResponse) response);
                    if (cached == null) return;
                    httpReq = cached;
                    tracking = cached;
                    request = cached;
                    body = cached.cachedBody();
                }
            }

            // 2.1.0: the same call, already verified and permitted by the
            // consent filter in front: one verify, one audit row. A route that
            // sends a summary, a digest or money asks more than that filter
            // did and is verified here.
            if (consented != null && !bodyRoute && consented.answersFor(original, scopeUsed)) {
                consented.publish(httpReq, this);
                setOrRemove(httpReq, DECLARED_SCOPE_ATTRIBUTE,
                    scopeUsed == null || scopeUsed.isBlank() ? null : scopeUsed);
                setOrRemove(httpReq, ACTION_BODY_SCOPES_ATTRIBUTE, options.bodyScopes());
                if (options.reportOutcomeAfterResponse() && isReportable(consented.auditRowId())
                        && consented.claimReport()) {
                    ownAuditRowId = consented.auditRowId();
                    tracking = new AsyncTrackingHttpServletRequest(httpReq);
                    request = tracking;
                }
                chain.doFilter(request, response);
                reportAfterChain(introspectionClient, tracking, response, ownAuditRowId);
                return;
            }

            // 2.1.0: the money of this action. A provider that throws fails
            // the call before verify; null means this request moves none.
            ActionMoney money = null;
            if (bodyRoute && options.actionMoney() != null) {
                try {
                    money = options.actionMoney().money(httpReq, body.clone());
                } catch (Exception e) {
                    // Exception, not RuntimeException: a provider written in
                    // Kotlin (or one that throws through a generic) can let a
                    // checked exception out of a method that declares none.
                    logger.warn("AgentAdmit: action money provider failed ({}); call refused",
                        e.getClass().getName());
                    httpReq.setAttribute(ACTION_MONEY_ERROR_ATTRIBUTE,
                        new AgentAdmitException.ActionMoneyOptionError(e));
                    writeError((HttpServletResponse) response, 500, "server_error",
                        AgentAdmitException.ActionMoneyOptionError.MESSAGE);
                    return;
                }
            }

            // 2.1.0: a confirmation is staged only for a call that declares
            // the scope it exercises. Money without a usable scope is never
            // sent on a standing grant alone: the call fails locally.
            if (money != null && (scopeUsed == null || scopeUsed.isBlank()
                    || scopeUsed.length() > VerifyTelemetry.MAX_SCOPE_USED_LENGTH)) {
                logger.warn("AgentAdmit: action money given but the route's scope could not be resolved; call refused");
                httpReq.setAttribute(ACTION_MONEY_ERROR_ATTRIBUTE,
                    new AgentAdmitException.ActionMoneyOptionError(null));
                writeError((HttpServletResponse) response, 500, "server_error", MONEY_WITHOUT_SCOPE_MESSAGE);
                return;
            }

            try {
                // Per-call audit telemetry: declare the enforced scope (when a
                // resolver can determine it before dispatch), the request path
                // (query string stripped), and the method on the verify call.
                // The agent's attestation header rides along whenever present.
                VerifyTelemetry telemetry = VerifyTelemetry.forRequest(
                        httpReq,
                        scopeUsed,
                        VerifyTelemetry.requestDigestFor(body),
                        bodyRoute ? describeAction(httpReq, body) : null,
                        money);
                if (front != null) telemetry = telemetry.withConsentFirst();
                IntrospectionClient.IntrospectionResult result =
                    introspectionClient.verify(token, telemetry);
                if (front != null) {
                    if (!java.util.Objects.equals(front.owner(), result.userId())) {
                        writeError((HttpServletResponse) response, 401, "invalid_token",
                            "Two verify answers for this call name different users");
                        return;
                    }
                    if (result.consent() != null && Boolean.FALSE.equals(result.consent().get("granted"))) {
                        writeError((HttpServletResponse) response, 403, "consent_not_granted",
                            CallerConsentFilter.AGENTS_NOT_ENABLED_MESSAGE);
                        return;
                    }
                    httpReq.setAttribute(ConsentedCall.FRONT_ATTRIBUTE, front);
                }
                if (consented != null) consented.publishDecision(httpReq);

                httpReq.setAttribute("agentadmit.authType", "agent");
                // Written (or removed) on EVERY verify, so a second pass of the
                // filter over the same request (a forward) never leaves the
                // scope of an earlier verification behind.
                // The scope as SENT, and only when it is exactly the scope
                // the resolver returned. A value VerifyTelemetry had to
                // shorten is not the route's scope (a resolved scope longer
                // than the wire cap whose first characters equal a forScopes
                // scope misses the set raw and would equal it once
                // shortened): nothing is recorded then, and @RequireScope
                // refuses a handler that needs the match.
                String declaredScope = telemetry.scopeUsed();
                setOrRemove(httpReq, DECLARED_SCOPE_ATTRIBUTE,
                    declaredScope != null && declaredScope.equals(scopeUsed) ? declaredScope : null);
                setOrRemove(httpReq, ACTION_BODY_SCOPES_ATTRIBUTE, options.bodyScopes());
                setOrRemove(httpReq, ACTION_MONEY_SENT_ATTRIBUTE, money != null ? Boolean.TRUE : null);
                httpReq.setAttribute("agentadmit.userId", result.userId());
                httpReq.setAttribute("agentadmit.scopes", result.scopes());
                httpReq.setAttribute("agentadmit.connectionId", result.connectionId());
                httpReq.setAttribute("agentadmit.agentLabel", result.agentLabel());
                httpReq.setAttribute("agentadmit.presence", result.presence());
                // 2.1.0: written or removed on every verify, so a second pass
                // over the same request never keeps an earlier pass's
                // confirmation, audit row or agent fields.
                setOrRemove(httpReq, "agentadmit.actionConfirmation", result.actionConfirmation());
                setOrRemove(httpReq, "agentadmit.auditRowId", result.auditRowId());
                setOrRemove(httpReq, "agentadmit.designatedAgent", result.designatedAgent());
                setOrRemove(httpReq, "agentadmit.agentReported", result.agentReported());
                ownAuditRowId = result.auditRowId();
                // Accepted: Spring MVC's result dispatch of this same call
                // is not verified again (see the dispatcher-types note above).
                httpReq.setAttribute(VERIFIED_CALL_ATTRIBUTE, verifiedCallOf(this, original, token));
                if (consented != null) consented.supersededBy(this, httpReq);
                // A call this pass will report: what goes down the chain
                // remembers a startAsync (the body wrapper already does).
                if (tracking == null && options.reportOutcomeAfterResponse()
                        && isReportable(ownAuditRowId)) {
                    tracking = new AsyncTrackingHttpServletRequest(httpReq);
                    httpReq = tracking;
                    request = tracking;
                }

                logger.debug("AgentAdmit: validated agent token for user={} scopes={}", 
                    result.userId(), result.scopes());

            } catch (AgentAdmitException.ActiveErrorDenial e) {
                // The hosted service refused this call on an active token
                // (e.g. insufficient_scope, bound_exceeded,
                // confirmation_required — whose body carries the staged
                // confirmation link — or an unknown refusal code). Always a
                // 403 denial with the canonical body
                // for the code — never a pass-through, and the chain is NOT
                // continued.
                HttpServletResponse httpResp = (HttpServletResponse) response;
                httpResp.setStatus(e.getStatusCode());
                httpResp.setContentType("application/json;charset=UTF-8");
                httpResp.getWriter().write(e.getResponseBody());
                return;
            } catch (AgentAdmitException.ActionFieldsRejectedError e) {
                // 2.1.0: the hosted service refused the app's own amount,
                // currency or payee: the app's bug, not the agent's token.
                writeError((HttpServletResponse) response, 500, "server_error", e.getMessage());
                return;
            } catch (AgentAdmitException e) {
                // 2.1.0: built by the JSON encoder (a hosted description
                // with a line break or a backslash stays valid JSON), with a
                // fallback for a description the hosted service sent as null.
                writeError((HttpServletResponse) response, e.getStatusCode(),
                    e.getStatusCode() == 401 ? "invalid_token" : "introspection_failed",
                    e.getMessage() != null ? e.getMessage() : NO_DESCRIPTION_FALLBACK);
                return;
            }
        } else if (holdsAgentState(httpReq)) {
            // 2.1.0: this pass carries no agent token, and the request still
            // holds what an agent call left on it (a forward that removed or
            // swapped the credential; a wrapper earlier in the chain that
            // did). That belongs to another call: with it in place a
            // @RequireScope handler behind this pass would run on the earlier
            // call's agent, scope, confirmation and money markers. Removed
            // before the chain, so the handler answers 401 for this call.
            clearVerificationAttributes(httpReq);
        }

        chain.doFilter(request, response);

        if (options.reportOutcomeAfterResponse()) {
            reportAfterChain(introspectionClient, tracking, response, ownAuditRowId);
        }
    }

    /**
     * The agent token of a request, or {@code null} when its credential is
     * not one. RFC 7235: the scheme is case-insensitive and any number of
     * spaces may follow it; the token prefix is case-sensitive. Shared with
     * {@link CallerConsentFilter}.
     */
    static String agentTokenOf(HttpServletRequest request, AgentAdmitConfig config) {
        String auth = request.getHeader("Authorization");
        if (auth == null || auth.length() <= 7 || !auth.substring(0, 7).equalsIgnoreCase("Bearer ")) {
            return null;
        }
        String token = auth.substring(7).trim();
        return token.startsWith(config.getTokenPrefixAccess()) ? token : null;
    }

    static boolean isReportable(String auditRowId) {
        return auditRowId != null && !auditRowId.isBlank();
    }

    /**
     * Report the call of {@code auditRowId} by the status of the response,
     * after the chain returned normally (an exception is no answer to report).
     * Nothing for a pass that reports nothing: no row, or no request of its
     * own sent down the chain. Shared with {@link CallerConsentFilter}.
     *
     * <p>A handler that started asynchronous processing has no final status
     * yet, and whether it ends well is not observable from here (an aborted
     * write still completes the cycle with the status unchanged). Nothing is
     * reported; the app reports it. A Spring MVC result that is already
     * waiting for its dispatch counts too: some containers stop reporting
     * {@code isAsyncStarted()} once the dispatch has been requested. So does
     * any {@code startAsync} made through this pass's request, whatever the
     * request says now (a servlet that started async and dispatched at once).
     */
    static void reportAfterChain(IntrospectionClient client, AsyncTrackingHttpServletRequest tracking,
                                 ServletResponse response, String auditRowId) {
        if (tracking == null || !isReportable(auditRowId)
                || !(response instanceof HttpServletResponse httpResp)
                || tracking.asyncStartedDuringPass() || tracking.isAsyncStarted()
                || rendersConcurrentResult(tracking)) {
            return;
        }
        int status = httpResp.getStatus();
        IntrospectionClient.Outcome outcome = IntrospectionClient.Outcome.fromStatusCode(status);
        if (outcome == null) {
            return;
        }
        try {
            client.reportOutcome(auditRowId, outcome, IntrospectionClient.StatusClass.fromStatusCode(status));
        } catch (RuntimeException e) {
            logger.warn("AgentAdmit: outcome report for audit row {} failed; the app's response is unchanged: {}",
                auditRowId, e.getMessage());
        }
    }

    /**
     * The acceptance record of {@code filter} for this call, to be stored
     * under {@link #VERIFIED_CALL_ATTRIBUTE} once the filter has accepted it.
     * Shared with {@link CallerConsentFilter}.
     */
    static Object verifiedCallOf(Object filter, HttpServletRequest request, String token) {
        return new VerifiedCall(filter,
            VerifyTelemetry.requestDigestFor(token.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
            request.getMethod(), request.getRequestURI(), request.getQueryString());
    }

    /**
     * True when this pass is Spring MVC's dispatch of the asynchronous result
     * of the call {@code filter} itself was the last to accept on the
     * request: an {@code ASYNC} dispatch, a concurrent result on the
     * request's {@code WebAsyncManager}, and the acceptance record equal to
     * this call (same filter, token, method, request URI, query string).
     * "Same filter" is the same INSTANCE: the record is a Java record, whose
     * generated {@code equals} would compare the filter with
     * {@code equals}, and a subclass may define two instances as equal. An
     * acceptance by another instance is not this one's.
     * Such a pass is passed on without a verify call. Shared with
     * {@link CallerConsentFilter}, so neither filter verifies the result of
     * its own accepted call a second time.
     */
    static boolean isResultDispatchOfAcceptedCall(Object filter, HttpServletRequest request, String token) {
        return request.getDispatcherType() == DispatcherType.ASYNC
            && request.getAttribute(VERIFIED_CALL_ATTRIBUTE) instanceof VerifiedCall accepted
            && (accepted.filter() == filter || ConsentedCall.isSharedBy(request, filter))
            && rendersConcurrentResult(request)
            && isSameCall(accepted, request, token);
    }

    /** True when {@code verifiedCall} is a record of this token, method, request URI and query string. */
    static boolean isSameCall(Object verifiedCall, HttpServletRequest request, String token) {
        return verifiedCall instanceof VerifiedCall accepted
            && accepted.equals(verifiedCallOf(accepted.filter(), request, token));
    }

    /** True when {@code verifiedCall} is a record of a call with this token. */
    static boolean isSameToken(Object verifiedCall, String token) {
        return verifiedCall instanceof VerifiedCall accepted && accepted.tokenDigest().equals(
            VerifyTelemetry.requestDigestFor(token.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    /**
     * True when this dispatch is Spring MVC rendering the result of an
     * asynchronous handler: the request's {@code WebAsyncManager} holds a
     * concurrent result, which the handler adapter turns into the response
     * WITHOUT invoking the handler method again. False for every other
     * dispatch, and in an app without Spring MVC on the classpath.
     */
    private static boolean rendersConcurrentResult(HttpServletRequest request) {
        try {
            return request.getAttribute(
                    org.springframework.web.context.request.async.WebAsyncUtils.WEB_ASYNC_MANAGER_ATTRIBUTE)
                instanceof org.springframework.web.context.request.async.WebAsyncManager manager
                && manager.hasConcurrentResult();
        } catch (LinkageError | RuntimeException e) {
            return false;
        }
    }

    /**
     * Cache the request body, bounded. Returns {@code null} after writing
     * the refusal when the body is too large or cannot be read whole.
     */
    private CachedBodyHttpServletRequest cacheBody(HttpServletRequest httpReq, HttpServletResponse response)
            throws IOException {
        try {
            return new CachedBodyHttpServletRequest(httpReq, options.maxBodyBytes());
        } catch (CachedBodyHttpServletRequest.BodyTooLargeException e) {
            writeError(response, 413, "request_too_large",
                "The request body is larger than this route accepts.");
            return null;
        } catch (IOException | RuntimeException e) {
            logger.debug("AgentAdmit: request body could not be read: {}", e.getClass().getName());
            if (options.actionMoney() != null) {
                httpReq.setAttribute(ACTION_MONEY_ERROR_ATTRIBUTE,
                    new AgentAdmitException.ActionMoneyOptionError(null));
                writeError(response, 500, "server_error",
                    AgentAdmitException.ActionMoneyOptionError.MESSAGE);
            } else {
                writeError(response, 400, "invalid_request",
                    "The request body could not be read.");
            }
            return null;
        }
    }

    /**
     * Run the configured {@link ActionSummary} over the request and its cached
     * body. Returns {@code null} when none is configured or the supplier
     * throws — a description is telemetry, and telemetry never blocks a call
     * (the hosted service still refuses a confirm-each-time scope without a
     * confirmation, so nothing is weakened).
     */
    private String describeAction(HttpServletRequest request, byte[] body) {
        ActionSummary summary = options.actionSummary();
        if (summary == null) return null;
        try {
            return summary.describe(request, body == null ? new byte[0] : body.clone());
        } catch (Exception e) {
            logger.debug("AgentAdmit: action summary failed; omitting from telemetry", e);
            return null;
        }
    }

    private static void setOrRemove(HttpServletRequest request, String name, Object value) {
        if (value == null) request.removeAttribute(name);
        else request.setAttribute(name, value);
    }

    /**
     * 2.1.0: the description answered when the hosted service refused a
     * token and sent its {@code error_description} as JSON null (the text
     * {@link IntrospectionClient} uses when the field is missing).
     */
    static final String NO_DESCRIPTION_FALLBACK = "Token validation failed";

    /** The one writer of both filters' error bodies: a JSON encoder, never string concatenation. */
    static void writeError(HttpServletResponse response, int status, String error, String description)
            throws IOException {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("error", error);
        out.put("error_description", description != null ? description : NO_DESCRIPTION_FALLBACK);
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(JSON.writeValueAsString(out));
    }

    /**
     * Resolve the scope this request's route enforces, for {@code scope_used}
     * telemetry. Returns {@code null} (field omitted) when no resolver is
     * configured or resolution fails — telemetry never blocks verification.
     */
    private String resolveScopeUsed(HttpServletRequest request) {
        if (scopeResolver == null) return null;
        try {
            return scopeResolver.resolveRequiredScope(request);
        } catch (RuntimeException e) {
            // RuntimeException only, as before 2.1.0: a checked exception a
            // resolver lets out (Kotlin, a generic throw) is not turned into
            // "no scope". It leaves the filter and stops the call, because a
            // call verified without its scope asks for no confirmation.
            logger.debug("AgentAdmit: scope_used resolution failed; omitting from telemetry", e);
            return null;
        }
    }
}
