package com.agentadmit;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * Caller-Identity Consent filter: the "classify caller, then gate the right
 * independent path" recipe as a single servlet filter, so an app owner does
 * not have to hand-roll it.
 *
 * <p>One endpoint serves every caller class. On each request the filter:
 * <ol>
 *   <li>classifies the caller from the STRUCTURE of the credential (a class
 *       the caller cannot self-select), before any consent check;</li>
 *   <li>routes to that class's ISOLATED consent path; no path reads or
 *       inherits another class's preference;</li>
 *   <li>permits or denies, and exposes the resolved context as request
 *       attributes ({@code agentadmit.callerClass}, {@code agentadmit.consent},
 *       plus the standard agent attributes on the external-agent path).</li>
 * </ol>
 *
 * <ul>
 *   <li><b>external_agent</b> — an {@code ag_at_} access token: hosted
 *       introspection returns the external-agent consent verdict inline plus
 *       the granted scopes. Consent is evaluated BEFORE scope (a denied
 *       class must not learn scope state or step-up guidance). A missing or
 *       malformed verdict is resolved through the Consent Ledger, fail
 *       closed — absence is never a grant.</li>
 *   <li><b>in_app_ai</b> — your application's own server-side AI code path:
 *       the Consent Ledger {@code /consent/check} for the in-app-AI class.</li>
 *   <li><b>human_session</b> — your application's own permission model
 *       (sharing, roles, grants). Deferred to your existing authorization by
 *       default; opt in to a stored human-session switch with
 *       {@link Options#gateHuman()}.</li>
 * </ul>
 *
 * <p>The three decisions are independent: granting one never grants another.
 *
 * <p><b>SECURITY:</b> this is a consent gate, not an authenticator. It
 * classifies the caller and enforces the per-class CONSENT decision; it does
 * not by itself authenticate a human session. Register it AFTER your own
 * authentication. On the human_session path it defers to your application's
 * permission model and continues the chain without re-authenticating, so a
 * request carrying no agent token reaches your handler as a human session for
 * your own authorization to judge. The external_agent path is always
 * authenticated (hosted introspection); the in_app_ai path always evaluates
 * the ledger.
 *
 * <p><b>With an {@link AgentAdmitFilter} behind it.</b> Since 2.1.0 a call
 * both filters see in a {@code REQUEST} dispatch is verified once when they
 * share the introspection client, name the same scope (or that filter names
 * none), and that filter sends no summary, digest or money. On a confirm-each-time route whose action summary or
 * money that filter sends, give the scope to that filter only and leave
 * {@code requiredScope} out here: this filter sends no summary, digest or
 * money, so a confirmation its own scoped verify asks for would not cover
 * them, and the agent's single-use confirmation would be spent here.
 * The same holds with a {@code scopeGroup}: give the group to this filter
 * and a confirm-each-time scope to the one behind it. The group is asked for
 * after the verify call, whose answer names the owner, so with both here a
 * confirmation can be asked for, or spent, on a call the group then refuses
 * (the refused call never reaches the app).
 *
 * <p>In a {@code FORWARD}, {@code INCLUDE}, {@code ERROR} or {@code ASYNC}
 * dispatch each filter makes its own verify call. A confirm-each-time route
 * reached that way needs the same arrangement: the scope on one filter only,
 * or the second verify finds the confirmation spent. The one exception is the
 * next paragraph's: the dispatch that renders the asynchronous result of a
 * call this filter accepted, also when the filter behind it verified that
 * call again.
 *
 * <p><b>Dispatcher types (2.1.0).</b> Registered for {@code ASYNC}
 * dispatches as well as {@code REQUEST}, the filter passes on, without a
 * second verify call or consent check, the dispatch in which Spring MVC
 * renders the result of an asynchronous handler for the external-agent call
 * this same filter was the last to accept on the request (same token,
 * method, request URI and query string). A confirm-each-time confirmation is
 * single-use, so a second verify there would refuse a finished call. Every
 * other dispatch is verified, and every verifying pass first removes the
 * request attributes of an earlier verification. A dispatch without an
 * agent token removes them too, BEFORE {@code classifyNonAgent} and
 * {@code resolveDataOwnerId} run: what an earlier dispatch left on the
 * request (an agent verification, or this filter's decision for another
 * class) belongs to another call, and neither callback reads it. The class
 * this pass decided ({@code agentadmit.callerClass}) is published after
 * that removal.
 */
public class CallerConsentFilter implements Filter {

    /** Human users reaching data through the app's normal UI. */
    public static final String CALLER_CLASS_HUMAN_SESSION = ConsentClient.CALLER_CLASS_HUMAN_SESSION;
    /** The app's own AI features reading user data. */
    public static final String CALLER_CLASS_IN_APP_AI = ConsentClient.CALLER_CLASS_IN_APP_AI;
    /** Third-party AI agents connected through AgentAdmit. */
    public static final String CALLER_CLASS_EXTERNAL_AGENT = ConsentClient.CALLER_CLASS_EXTERNAL_AGENT;

    private static final Logger logger = LoggerFactory.getLogger(CallerConsentFilter.class);

    /** 2.1.0: the answer when {@link #classifyCaller} contradicts the credential of the request. */
    static final String INCONSISTENT_CLASS_MESSAGE =
        "classifyCaller must return human_session or in_app_ai for a request without an AgentAdmit token.";

    /**
     * Filter options. All fields are optional; {@link #defaults()} yields a
     * filter that enforces the external-agent path and defers the human path.
     *
     * @param resolveDataOwnerId resolves your app's identifier for the data
     *        owner whose resource is accessed. Required for the in_app_ai
     *        path, and for human_session when {@code gateHuman} is set. The
     *        external-agent owner comes from the token, so it is not used there.
     * @param classifyNonAgent distinguishes your app's own internal-AI code
     *        path from an ordinary human session, deterministically, from the
     *        STRUCTURE of the credential or request context (for example an
     *        internal service token), never a value the caller can set. Must
     *        return {@code human_session} or {@code in_app_ai}. Defaults to
     *        treating non-agent callers as human sessions.
     * @param requiredScope for the external_agent path, require this scope
     *        (403 {@code insufficient_scope} if not granted).
     * @param scopeGroup optional finer-than-class consent group. The verdict
     *        a verify call carries is class-wide, so since 2.1.0 an external
     *        agent that verdict permits is also checked against this group in
     *        the Consent Ledger (one consent check per call), fail closed.
     * @param gateHuman also gate the human_session class against a stored
     *        human-session consent switch. Off by default: the human path
     *        belongs to your own permission model.
     * @param reportOutcomeAfterResponse 2.1.0: report the outcome of a
     *        permitted external-agent call by the status of the app's
     *        response, exactly as
     *        {@link AgentAdmitFilter.Options#reportOutcomeAfterResponse()}
     *        does. Off by default. Nothing is reported for a refused call,
     *        a person's call or in-app AI.
     */
    public record Options(
        Function<HttpServletRequest, String> resolveDataOwnerId,
        Function<HttpServletRequest, String> classifyNonAgent,
        String requiredScope,
        String scopeGroup,
        boolean gateHuman,
        boolean reportOutcomeAfterResponse
    ) {
        /**
         * Constructor with the argument list before 2.1.0: no outcome report.
         *
         * @param resolveDataOwnerId resolves the data owner's identifier
         * @param classifyNonAgent   tells in-app AI from a human session
         * @param requiredScope      the scope an external agent needs, or {@code null}
         * @param scopeGroup         consent group for the ledger, or {@code null}
         * @param gateHuman          also gate human sessions
         */
        public Options(Function<HttpServletRequest, String> resolveDataOwnerId,
                       Function<HttpServletRequest, String> classifyNonAgent,
                       String requiredScope, String scopeGroup, boolean gateHuman) {
            this(resolveDataOwnerId, classifyNonAgent, requiredScope, scopeGroup, gateHuman, false);
        }

        /**
         * 2.1.0: these options with the outcome report on.
         *
         * @return a copy that reports the outcome of a permitted agent call
         */
        public Options withOutcomeReporting() {
            return new Options(resolveDataOwnerId, classifyNonAgent, requiredScope, scopeGroup, gateHuman, true);
        }

        /** Options enforcing external agents and deferring the human path. */
        public static Options defaults() {
            return new Options(null, null, null, null, false);
        }
    }

    private final AgentAdmitConfig config;
    private final IntrospectionClient introspectionClient;
    private final ConsentClient consentClient;
    private final Options options;
    private final AtomicBoolean unknownClassLogged = new AtomicBoolean();

    /**
     * Construct the filter.
     *
     * @param config              AgentAdmit configuration
     * @param introspectionClient client used to verify agent tokens
     * @param consentClient       client used for token-less consent checks
     * @param options             filter options; see {@link Options}
     */
    public CallerConsentFilter(
            AgentAdmitConfig config,
            IntrospectionClient introspectionClient,
            ConsentClient consentClient,
            Options options) {
        this.config = config;
        this.introspectionClient = introspectionClient;
        this.consentClient = consentClient;
        this.options = options == null ? Options.defaults() : options;
    }

    /**
     * Classify the caller from credential structure, before any consent
     * check. An {@code ag_at_} bearer token is an external agent; anything
     * else is resolved by {@link Options#classifyNonAgent()} (default:
     * human_session). The class is derived, never self-selected by the caller.
     *
     * <p><b>Overriding (2.1.0).</b> {@link #doFilter} reads the agent token
     * from the credential itself and verifies a request that carries one as
     * an external agent, whatever an override returns. For a request without
     * an agent token it calls this method, after it has removed what an
     * earlier dispatch left on the request, and processes the request as the
     * class returned: {@code human_session} or {@code in_app_ai}. Any other
     * result there ({@code external_agent} without a token, {@code null}, an
     * unknown value) is answered with HTTP 500 {@code server_error}; the
     * request is not passed on as a human session.
     *
     * @param request the incoming request
     * @return one of the CALLER_CLASS_* constants
     */
    public String classifyCaller(HttpServletRequest request) {
        if (agentTokenOf(request) != null) {
            return CALLER_CLASS_EXTERNAL_AGENT;
        }
        return classifyNonAgentCaller(request);
    }

    static final String AGENTS_NOT_ENABLED_MESSAGE = "The data owner has not enabled external agent access.";

    /** The agent token of this dispatch, or {@code null} when its credential is not one. */
    private String agentTokenOf(HttpServletRequest request) {
        return AgentAdmitFilter.agentTokenOf(request, config);
    }

    /** The class of a caller without an agent token: the app's callback decides, default human session. */
    private String classifyNonAgentCaller(HttpServletRequest request) {
        if (options.classifyNonAgent() != null) {
            String cls = options.classifyNonAgent().apply(request);
            if (CALLER_CLASS_IN_APP_AI.equals(cls)) {
                return CALLER_CLASS_IN_APP_AI;
            }
            // Once per filter. The value may come from a credential, so it is
            // not printed.
            if (!CALLER_CLASS_HUMAN_SESSION.equals(cls) && unknownClassLogged.compareAndSet(false, true)) {
                logger.error("AgentAdmit: classifyNonAgent returned neither human_session nor in_app_ai; "
                    + "such callers are treated as human sessions");
            }
        }
        return CALLER_CLASS_HUMAN_SESSION;
    }

    /** {@inheritDoc} */
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest httpReq = (HttpServletRequest) request;
        HttpServletResponse httpResp = (HttpServletResponse) response;
        // 2.1.0: agent token or not is read from the credential FIRST, with
        // no app callback, so the request can be cleared of an earlier
        // dispatch's values before any callback of this pass runs.
        String token = agentTokenOf(httpReq);

        // ── external_agent: hosted introspection carries the verdict + scopes ──
        if (token != null) {

            // 2.1.0: registered for ASYNC dispatches too, this filter passes
            // on Spring MVC's dispatch of the asynchronous result of the call
            // it was itself the last to accept on this request: no verify
            // (a confirm-each-time confirmation is single-use, and a replay
            // refusal would replace the result of a finished call), no
            // consent check, the attributes of the accepted call kept. The
            // same check AgentAdmitFilter makes; every other dispatch is
            // verified.
            if (AgentAdmitFilter.isResultDispatchOfAcceptedCall(this, httpReq, token)) {
                chain.doFilter(request, response);
                return;
            }

            // 2.1.0: a new verification starts here; the request holds
            // nothing of an earlier dispatch from this point on (no
            // acceptance, confirmation, audit row, agent, scope, consent or
            // class attribute), also when this one is refused. The class of
            // THIS pass is published after the removal.
            AgentAdmitFilter.clearVerificationAttributes(httpReq);
            httpReq.setAttribute("agentadmit.callerClass", CALLER_CLASS_EXTERNAL_AGENT);

            // Declare the exact exercised scope in the same hosted round trip.
            // consent_first guarantees a denied caller class cannot learn
            // scope state before this filter returns its consent 403.
            VerifyTelemetry telemetry =
                VerifyTelemetry.forConsentFirstRequest(httpReq, options.requiredScope());
            IntrospectionClient.IntrospectionResult result;
            try {
                result = introspectionClient.verify(token, telemetry);
            } catch (AgentAdmitException.ActiveErrorDenial e) {
                // Hosted refusal of this call on an active token (e.g.
                // bound_exceeded): always a 403 denial with the canonical
                // body for the code — never a pass-through.
                httpResp.setStatus(e.getStatusCode());
                httpResp.setContentType("application/json;charset=UTF-8");
                httpResp.getWriter().write(e.getResponseBody());
                return;
            } catch (AgentAdmitException e) {
                writeError(httpResp, e.getStatusCode(),
                    e.getStatusCode() == 401 ? "invalid_token" : "introspection_failed",
                    e.getMessage());
                return;
            }

            // Consent first (Patent FIG. 3: the class consent decision precedes
            // scope evaluation). Checking scope first leaked granted-scope state
            // and step-up guidance to callers whose class the owner had denied.
            // The hosted service omits the verdict when its consent-store read
            // fails (designed degraded mode), so an absent or malformed verdict
            // is resolved through the Consent Ledger — never treated as a grant.
            //
            // The inline verdict is class-wide. A refusal there stands; a
            // grant does not speak for a named scope group, so the Ledger is
            // asked for that group too.
            Map<String, Object> consent = result.consent();
            boolean inline = consent != null && consent.get("granted") instanceof Boolean;
            if (!inline || (Boolean.TRUE.equals(consent.get("granted")) && hasScopeGroup())) {
                String owner = result.userId();
                if (owner == null || owner.isEmpty()) {
                    writeError(httpResp, 503, "consent_unavailable",
                        "introspection carried no resolvable data owner for the consent check");
                    return;
                }
                consent = askLedger(owner, CALLER_CLASS_EXTERNAL_AGENT);
                if (consent == null) {
                    writeError(httpResp, 503, "consent_unavailable", "Consent check failed");
                    return;
                }
            }
            if (!Boolean.TRUE.equals(consent.get("granted"))) {
                writeError(httpResp, 403, "consent_not_granted", AGENTS_NOT_ENABLED_MESSAGE);
                return;
            }

            if (options.requiredScope() != null) {
                List<String> granted = result.scopes() == null ? List.of() : result.scopes();
                if (!granted.contains(options.requiredScope())) {
                    writeError(httpResp, 403, "insufficient_scope",
                        "This action requires '" + options.requiredScope() + "' scope.");
                    return;
                }
            }

            httpReq.setAttribute("agentadmit.authType", "agent");
            httpReq.setAttribute("agentadmit.userId", result.userId());
            httpReq.setAttribute("agentadmit.scopes", result.scopes());
            httpReq.setAttribute("agentadmit.connectionId", result.connectionId());
            httpReq.setAttribute("agentadmit.agentLabel", result.agentLabel());
            httpReq.setAttribute("agentadmit.presence", result.presence());
            // 2.1.0: written or removed on every verify, as AgentAdmitFilter
            // does, so a forward from a route that filter verified keeps
            // nothing of that pass: not its confirmation or audit row, and
            // not the scope and money markers @RequireScope reads (this
            // filter reads no body and sends no amount).
            setOrRemove(httpReq, "agentadmit.designatedAgent", result.designatedAgent());
            setOrRemove(httpReq, "agentadmit.agentReported", result.agentReported());
            setOrRemove(httpReq, "agentadmit.actionConfirmation", result.actionConfirmation());
            setOrRemove(httpReq, "agentadmit.auditRowId", result.auditRowId());
            httpReq.removeAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE);
            httpReq.removeAttribute(AgentAdmitFilter.ACTION_BODY_SCOPES_ATTRIBUTE);
            httpReq.removeAttribute(AgentAdmitFilter.ACTION_MONEY_SENT_ATTRIBUTE);
            httpReq.removeAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE);
            httpReq.setAttribute("agentadmit.consent", consent);
            // Accepted (token, consent and scope): the record that lets the
            // result dispatch of this same call pass without a second verify.
            httpReq.setAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE,
                AgentAdmitFilter.verifiedCallOf(this, httpReq, token));

            // While the chain runs, an AgentAdmitFilter behind this one goes
            // by this verification for the same call.
            String sent = telemetry.scopeUsed();
            ConsentedCall call = new ConsentedCall(this, introspectionClient, httpReq,
                sent != null && sent.equals(options.requiredScope()) ? sent : null, result.auditRowId());
            AsyncTrackingHttpServletRequest tracking = null;
            if (options.reportOutcomeAfterResponse()
                    && AgentAdmitFilter.isReportable(result.auditRowId()) && call.claimReport()) {
                tracking = new AsyncTrackingHttpServletRequest(httpReq);
            }
            Object outerFront = httpReq.getAttribute(ConsentedCall.FRONT_ATTRIBUTE);
            httpReq.setAttribute(ConsentedCall.FRONT_ATTRIBUTE, call);
            try {
                chain.doFilter(tracking != null ? tracking : request, response);
            } finally {
                call.end();
                setOrRemove(httpReq, ConsentedCall.FRONT_ATTRIBUTE, outerFront);
            }
            AgentAdmitFilter.reportAfterChain(introspectionClient, tracking, response, result.auditRowId());
            return;
        }

        // 2.1.0: this dispatch carries no agent token. Whatever an earlier
        // dispatch of the same request left (an internal forward that
        // swapped the credential: the confirmation, audit row, agent, scope,
        // consent verdict, class and acceptance record of an agent
        // verification, or this filter's decision for another class) belongs
        // to another call. It is removed BEFORE the app's classifier runs,
        // so neither classifyNonAgent nor resolveDataOwnerId reads it, a
        // classifier that throws leaves none of it, and none of it stays
        // visible beside this class's own decision, granted or refused.
        AgentAdmitFilter.clearVerificationAttributes(httpReq);
        // The public classifier, so a subclass that overrides it still
        // decides this class (it did before 2.1.0). The request is processed
        // as the class it returns or not at all: a result that is not one of
        // the two classes a request without an agent token can have is
        // refused, not run down the human path under another name.
        String callerClass = classifyCaller(httpReq);
        if (!CALLER_CLASS_IN_APP_AI.equals(callerClass) && !CALLER_CLASS_HUMAN_SESSION.equals(callerClass)) {
            logger.warn("AgentAdmit: classifyCaller returned a class a request without an agent token cannot have; call refused");
            writeError(httpResp, 500, "server_error", INCONSISTENT_CLASS_MESSAGE);
            return;
        }
        httpReq.setAttribute("agentadmit.callerClass", callerClass);

        // ── in_app_ai: your own AI code path, gated on the ledger ─────────────
        if (CALLER_CLASS_IN_APP_AI.equals(callerClass)) {
            String owner = resolveOwner(httpReq);
            if (owner == null) {
                writeError(httpResp, 500, "server_error",
                    "resolveDataOwnerId is required for the in_app_ai path");
                return;
            }
            Map<String, Object> verdict = askLedger(owner, CALLER_CLASS_IN_APP_AI);
            if (verdict == null) {
                writeError(httpResp, 503, "consent_unavailable", "Consent check failed");
                return;
            }
            if (!Boolean.TRUE.equals(verdict.get("granted"))) {
                writeError(httpResp, 403, "consent_not_granted",
                    "The data owner has not enabled in-app AI analysis.");
                return;
            }
            httpReq.setAttribute("agentadmit.authType", "in_app_ai");
            httpReq.setAttribute("agentadmit.consent", verdict);
            chain.doFilter(request, response);
            return;
        }

        // ── human_session: your own permission model (Branch A) ────────────────
        if (options.gateHuman()) {
            String owner = resolveOwner(httpReq);
            if (owner == null) {
                writeError(httpResp, 500, "server_error",
                    "resolveDataOwnerId is required when gateHuman is set");
                return;
            }
            Map<String, Object> verdict = askLedger(owner, CALLER_CLASS_HUMAN_SESSION);
            if (verdict == null) {
                writeError(httpResp, 503, "consent_unavailable", "Consent check failed");
                return;
            }
            if (!Boolean.TRUE.equals(verdict.get("granted"))) {
                writeError(httpResp, 403, "consent_not_granted",
                    "The data owner has not enabled this access.");
                return;
            }
            httpReq.setAttribute("agentadmit.authType", "user");
            httpReq.setAttribute("agentadmit.consent", verdict);
            chain.doFilter(request, response);
            return;
        }

        // Default: defer the human path to the app's existing authorization.
        httpReq.setAttribute("agentadmit.authType", "user");
        chain.doFilter(request, response);
    }

    private boolean hasScopeGroup() {
        return options.scopeGroup() != null && !options.scopeGroup().isBlank();
    }

    /**
     * The Ledger's verdict, or {@code null} when it gave none: an unreachable
     * or erroring ledger, or an answer without a true or false, denies.
     */
    private Map<String, Object> askLedger(String owner, String callerClass) {
        try {
            Map<String, Object> verdict = consentClient.checkConsent(owner, callerClass, options.scopeGroup());
            if (verdict != null && verdict.get("granted") instanceof Boolean) {
                return verdict;
            }
            logger.warn("Consent Ledger answered the {} check without a verdict", callerClass);
        } catch (Exception e) {
            logger.warn("Consent Ledger unavailable for {} check: {}", callerClass, e.getMessage());
        }
        return null;
    }

    private String resolveOwner(HttpServletRequest request) {
        if (options.resolveDataOwnerId() == null) {
            return null;
        }
        String owner = options.resolveDataOwnerId().apply(request);
        return (owner == null || owner.isEmpty()) ? null : owner;
    }

    /** 2.1.0: the JSON encoder {@link AgentAdmitFilter} uses, with its fallback for a null description. */
    private static void writeError(HttpServletResponse response, int status, String error, String description)
            throws IOException {
        AgentAdmitFilter.writeError(response, status, error, description);
    }

    private static void setOrRemove(HttpServletRequest request, String name, Object value) {
        if (value == null) request.removeAttribute(name);
        else request.setAttribute(name, value);
    }
}
