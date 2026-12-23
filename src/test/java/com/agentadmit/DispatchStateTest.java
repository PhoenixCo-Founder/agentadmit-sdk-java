package com.agentadmit;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.net.ssl.SSLSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What one dispatch of a request reads of an EARLIER dispatch of the same
 * request (2.1.0, second read 14). One rule, tested over the whole matrix
 * of filter, credential of this dispatch, state the earlier dispatch left
 * and outcome of this pass:
 *
 * <p>a pass that is not the result dispatch of its own accepted call lets no
 * {@code agentadmit.*} value of an earlier dispatch be read by an app
 * callback it runs (scope resolver, summary, money, {@code classifyNonAgent},
 * {@code resolveDataOwnerId}) or by the chain after it, and leaves none
 * after a refusal or a throw.
 *
 * <p>One cell is a stated exception: {@code AgentAdmitFilter} on a dispatch
 * without an agent token leaves a NON-agent decision of
 * {@code CallerConsentFilter} in place (it cannot tell one made earlier in
 * the same dispatch from one made in an earlier dispatch, and it decides
 * nothing for a caller without a token).
 */
class DispatchStateTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String OLD_AGENT =
        "{\"active\":true,\"user_id\":\"user_0\",\"connection_id\":\"conn_0\","
            + "\"scopes\":[\"write:payments\"],\"agent_label\":\"Old Agent\",\"audit_row_id\":\"row_A\","
            + "\"action_confirmation\":{\"action_session_id\":\"asess_abc\",\"consumed\":true},"
            + "\"consent\":{\"caller_class\":\"external_agent\",\"granted\":true,\"source\":\"setting\"}}";
    private static final String NEW_AGENT =
        "{\"active\":true,\"user_id\":\"user_2\",\"connection_id\":\"conn_2\","
            + "\"scopes\":[\"write:refunds\"],\"agent_label\":\"New Agent\",\"audit_row_id\":\"row_B\","
            + "\"consent\":{\"caller_class\":\"external_agent\",\"granted\":true,\"source\":\"default\"}}";
    private static final String UNKNOWN_TOKEN =
        "{\"active\":false,\"error\":\"invalid_token\",\"error_description\":\"gone\"}";

    private static HttpResponse<String> stub(int status, String body) {
        HttpHeaders headers = HttpHeaders.of(Map.of(), (a, b) -> true);
        return new HttpResponse<>() {
            @Override public int statusCode() { return status; }
            @Override public HttpRequest request() { return null; }
            @Override public Optional<HttpResponse<String>> previousResponse() { return Optional.empty(); }
            @Override public HttpHeaders headers() { return headers; }
            @Override public String body() { return body; }
            @Override public Optional<SSLSession> sslSession() { return Optional.empty(); }
            @Override public URI uri() { return URI.create("https://agentadmit.example/api/v1/verify"); }
            @Override public HttpClient.Version version() { return HttpClient.Version.HTTP_1_1; }
        };
    }

    private static AgentAdmitConfig config() {
        AgentAdmitConfig c = new AgentAdmitConfig();
        c.setApiKey("aa_test_dummy");
        c.setAppId("app_test");
        return c;
    }

    private static class Answers extends IntrospectionClient {
        final HttpResponse<String> response;
        final AtomicInteger calls = new AtomicInteger();
        Answers(HttpResponse<String> response) { super(config()); this.response = response; }
        @Override HttpResponse<String> sendIntrospectionRequest(String token, VerifyTelemetry telemetry) {
            calls.incrementAndGet();
            return response;
        }
        @Override void sleepBeforeRetry(long ms) { }
    }

    private static class Ledger extends ConsentClient {
        final HttpResponse<String> response;
        Ledger(HttpResponse<String> response) { super(config()); this.response = response; }
        @Override HttpResponse<String> sendConsentRequest(HttpRequest request) { return response; }
    }

    private static String verdict(String callerClass, boolean granted) {
        return "{\"caller_class\":\"" + callerClass + "\",\"granted\":" + granted + ",\"source\":\"setting\"}";
    }

    /** One request object across both dispatches; its credential can change in between. */
    private static MockHttpServletRequest request(String[] authorization) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments") {
            @Override public String getHeader(String name) {
                return "Authorization".equalsIgnoreCase(name) ? authorization[0] : super.getHeader(name);
            }
        };
        req.setContentType("application/json");
        req.setContent("{}".getBytes(StandardCharsets.UTF_8));
        return req;
    }

    private static Map<String, Object> sdkAttributes(HttpServletRequest request) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String name : Collections.list(request.getAttributeNames())) {
            if (name.startsWith("agentadmit.")) out.put(name, request.getAttribute(name));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void sneak(Throwable t) throws E { throw (E) t; }

    private enum Under { AGENT_ADMIT_FILTER, CALLER_CONSENT_FILTER }
    private enum Credential { AGENT_TOKEN, NO_AGENT_TOKEN }
    private enum Earlier { NONE, AGENT_VERIFICATION_BY_AGENT_ADMIT_FILTER, AGENT_VERIFICATION_BY_CALLER_CONSENT_FILTER,
        NON_AGENT_DECISION_BY_CALLER_CONSENT_FILTER }
    private enum Outcome { ACCEPTED, REFUSED, CALLBACK_THROWS }

    /** The earlier dispatch: runs a real filter and returns the request it passed on. */
    private static HttpServletRequest earlierDispatch(Earlier earlier, MockHttpServletRequest req, String[] authorization)
            throws Exception {
        MockFilterChain chain = new MockFilterChain();
        switch (earlier) {
            case NONE -> { return req; }
            case AGENT_VERIFICATION_BY_AGENT_ADMIT_FILTER -> {
                authorization[0] = "Bearer ag_at_old_token";
                new AgentAdmitFilter(config(), new Answers(stub(200, OLD_AGENT)), r -> "write:payments",
                    AgentAdmitFilter.Options.defaults()
                        .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
                        .forScopes(Set.of("write:payments")))
                    .doFilter(req, new MockHttpServletResponse(), chain);
            }
            case AGENT_VERIFICATION_BY_CALLER_CONSENT_FILTER -> {
                authorization[0] = "Bearer ag_at_old_token";
                new CallerConsentFilter(config(), new Answers(stub(200, OLD_AGENT)), null,
                    new CallerConsentFilter.Options(null, null, "write:payments", null, false))
                    .doFilter(req, new MockHttpServletResponse(), chain);
            }
            default -> {
                authorization[0] = null;
                new CallerConsentFilter(config(), null, new Ledger(stub(200, verdict("in_app_ai", true))),
                    new CallerConsentFilter.Options(r -> "user_0", r -> "in_app_ai", null, null, false))
                    .doFilter(req, new MockHttpServletResponse(), chain);
            }
        }
        assertNotNull(chain.getRequest(), earlier + ": the earlier dispatch was accepted");
        return (HttpServletRequest) chain.getRequest();
    }

    /** Names of earlier values still readable: same name, equal value, and not a value this pass may publish itself. */
    private static List<String> leaks(Map<String, Object> earlier, HttpServletRequest now, Set<String> ownMayEqual) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Object> e : earlier.entrySet()) {
            Object value = now.getAttribute(e.getKey());
            if (value != null && value.equals(e.getValue()) && !ownMayEqual.contains(e.getKey())) out.add(e.getKey());
        }
        return out;
    }

    @TestFactory
    List<DynamicTest> noValueOfAnEarlierDispatchIsReadOrLeft() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Under under : Under.values()) {
            for (Credential credential : Credential.values()) {
                for (Earlier earlier : Earlier.values()) {
                    for (Outcome outcome : Outcome.values()) {
                        // AgentAdmitFilter decides nothing without a token: one cell, "passes on".
                        if (under == Under.AGENT_ADMIT_FILTER && credential == Credential.NO_AGENT_TOKEN
                                && outcome != Outcome.ACCEPTED) continue;
                        // CallerConsentFilter runs no app callback for an agent token.
                        if (under == Under.CALLER_CONSENT_FILTER && credential == Credential.AGENT_TOKEN
                                && outcome == Outcome.CALLBACK_THROWS) continue;
                        tests.add(DynamicTest.dynamicTest(
                            under + " / " + credential + " / earlier: " + earlier + " / " + outcome,
                            () -> cell(under, credential, earlier, outcome)));
                    }
                }
            }
        }
        assertEquals(36, tests.size(), "every cell of the matrix that exists");
        return tests;
    }

    private static void cell(Under under, Credential credential, Earlier earlier, Outcome outcome) throws Exception {
        String[] authorization = {null};
        HttpServletRequest req = earlierDispatch(earlier, request(authorization), authorization);
        Map<String, Object> before = sdkAttributes(req);
        if (earlier != Earlier.NONE) assertFalse(before.isEmpty(), "the earlier dispatch left its values");
        authorization[0] = credential == Credential.AGENT_TOKEN ? "Bearer ag_at_new_token" : null;

        // What this pass's own callbacks read: every agentadmit.* name they
        // can see that the pass did not publish itself before calling them.
        List<String> read = new ArrayList<>();
        java.util.function.BiConsumer<String, HttpServletRequest> look = (who, r) -> {
            Map<String, Object> visible = sdkAttributes(r);
            if (who.equals("summary") || who.equals("money")) {
                if ("write:refunds".equals(visible.get(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))) {
                    visible.remove(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE);
                }
            }
            if (who.equals("owner") && "human_session".equals(visible.get("agentadmit.callerClass"))) {
                visible.remove("agentadmit.callerClass");
            }
            for (String name : visible.keySet()) read.add(who + ":" + name);
        };
        RuntimeException boom = new IllegalStateException("boom");
        java.io.IOException checked = new java.io.IOException("checked");

        Filter filter;
        Set<String> ownMayEqual = Set.of();
        HttpResponse<String> hosted = outcome == Outcome.REFUSED ? stub(401, UNKNOWN_TOKEN) : stub(200, NEW_AGENT);
        if (under == Under.AGENT_ADMIT_FILTER) {
            RequiredScopeResolver resolver = r -> {
                look.accept("resolver", r);
                if (outcome == Outcome.CALLBACK_THROWS) DispatchStateTest.<RuntimeException>sneak(checked);
                return "write:refunds";
            };
            filter = new AgentAdmitFilter(config(), new Answers(hosted), resolver,
                AgentAdmitFilter.Options
                    .withActionSummary((r, b) -> { look.accept("summary", r); return "Refund"; })
                    .withActionMoney((r, b) -> { look.accept("money", r); return null; }));
            if (credential == Credential.AGENT_TOKEN && outcome == Outcome.ACCEPTED) {
                ownMayEqual = Set.of("agentadmit.authType");
            }
        } else if (credential == Credential.AGENT_TOKEN) {
            filter = new CallerConsentFilter(config(), new Answers(hosted), null,
                new CallerConsentFilter.Options(
                    r -> { look.accept("owner", r); return "user_2"; },
                    r -> { look.accept("classifier", r); return "human_session"; },
                    "write:refunds", null, false));
            ownMayEqual = outcome == Outcome.ACCEPTED
                ? Set.of("agentadmit.authType", "agentadmit.callerClass") : Set.of("agentadmit.callerClass");
        } else {
            filter = new CallerConsentFilter(config(), null,
                new Ledger(stub(200, verdict("human_session", outcome != Outcome.REFUSED))),
                new CallerConsentFilter.Options(
                    r -> { look.accept("owner", r); return "user_2"; },
                    r -> {
                        look.accept("classifier", r);
                        if (outcome == Outcome.CALLBACK_THROWS) throw boom;
                        return "human_session";
                    },
                    null, null, true));
        }

        boolean[] continued = {false};
        List<String> readByTheChain = new ArrayList<>();
        Set<String> allowed = ownMayEqual;
        FilterChain chain = (rq, rs) -> {
            continued[0] = true;
            readByTheChain.addAll(leaks(before, (HttpServletRequest) rq, allowed));
        };
        MockHttpServletResponse resp = new MockHttpServletResponse();

        boolean stated = under == Under.AGENT_ADMIT_FILTER && credential == Credential.NO_AGENT_TOKEN
            && earlier == Earlier.NON_AGENT_DECISION_BY_CALLER_CONSENT_FILTER;
        if (outcome == Outcome.CALLBACK_THROWS) {
            Throwable thrown = assertThrows(Throwable.class, () -> filter.doFilter(req, resp, chain));
            assertSame(under == Under.AGENT_ADMIT_FILTER ? checked : boom, thrown);
            assertFalse(continued[0], "the chain does not continue");
        } else {
            filter.doFilter(req, resp, chain);
            if (outcome == Outcome.ACCEPTED) {
                assertTrue(continued[0], "the chain continues");
            } else {
                assertFalse(continued[0], "the chain does not continue");
                assertTrue(resp.getStatus() >= 400);
            }
        }

        if (stated) {
            // The stated exception: a non-agent decision is not agent state.
            assertEquals(before, sdkAttributes(req), "a non-agent decision of CallerConsentFilter is left as it is");
            return;
        }
        assertEquals(List.of(), read, "no callback of this pass reads a value it did not publish itself");
        assertEquals(List.of(), readByTheChain, "the chain after this pass reads no earlier value");
        assertEquals(List.of(), leaks(before, req, ownMayEqual), "no earlier value is left on the request");
        if (outcome != Outcome.ACCEPTED) {
            assertNull(req.getAttribute("agentadmit.authType"), "a pass that did not accept publishes no identity");
            assertNull(req.getAttribute("agentadmit.userId"));
            assertNull(req.getAttribute("agentadmit.consent"));
            assertNull(req.getAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE));
        }
        if (under == Under.CALLER_CONSENT_FILTER && outcome != Outcome.CALLBACK_THROWS) {
            assertEquals(credential == Credential.AGENT_TOKEN ? "external_agent" : "human_session",
                req.getAttribute("agentadmit.callerClass"), "the class this pass decided, published after the removal");
        }
        if (under == Under.CALLER_CONSENT_FILTER && outcome == Outcome.CALLBACK_THROWS) {
            assertEquals(Map.of(), sdkAttributes(req), "a classifier that throws leaves nothing");
        }
        if (under == Under.AGENT_ADMIT_FILTER && credential == Credential.NO_AGENT_TOKEN) {
            assertEquals(Map.of(), sdkAttributes(req), "nothing of an agent call stays for a call without a token");
        }
        if (under == Under.AGENT_ADMIT_FILTER && credential == Credential.AGENT_TOKEN && outcome == Outcome.ACCEPTED) {
            assertEquals("user_2", req.getAttribute("agentadmit.userId"));
            assertNull(req.getAttribute("agentadmit.callerClass"), "AgentAdmitFilter publishes no class");
            assertNull(req.getAttribute("agentadmit.consent"));
        }
    }

    // ---- J1 through Spring MVC and the real scope aspect ----

    private static final AtomicInteger INVOKED = new AtomicInteger();

    @org.springframework.web.bind.annotation.RestController
    static class ScopedController {
        @org.springframework.web.bind.annotation.PostMapping("/api/payments")
        @RequireScope("write:payments")
        @org.springframework.web.bind.annotation.ResponseStatus(org.springframework.http.HttpStatus.CREATED)
        public String pay() { INVOKED.incrementAndGet(); return "paid"; }
    }

    private static Object behindTheAspect(Object controller) {
        org.springframework.aop.aspectj.annotation.AspectJProxyFactory factory =
            new org.springframework.aop.aspectj.annotation.AspectJProxyFactory(controller);
        factory.setProxyTargetClass(true);
        factory.addAspect(new ScopeEnforcementAspect());
        return factory.getProxy();
    }

    /** As a forward or an app filter that removes or replaces the credential of the call. */
    private static Filter credentialBecomes(String authorization) {
        return (rq, rs, chain) -> chain.doFilter(new HttpServletRequestWrapper((HttpServletRequest) rq) {
            @Override public String getHeader(String name) {
                return "Authorization".equalsIgnoreCase(name) ? authorization : super.getHeader(name);
            }
        }, rs);
    }

    /**
     * An accepted agent call (same scope, a consumed confirmation, an audit
     * row, money sent) passes through AgentAdmitFilter a second time with
     * its credential removed or replaced by a session credential. The
     * {@code @RequireScope} handler behind it answers 401 and does not run
     * on the first pass's verification.
     */
    @Test
    void aRequireScopeHandlerDoesNotRunOnAnEarlierPassOnceTheCredentialIsGone() throws Exception {
        AgentAdmitFilter.Options money = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"));
        for (String replaced : new String[] {null, "Bearer session_abc"}) {
            INVOKED.set(0);
            Answers second = new Answers(stub(200, OLD_AGENT));
            Map<String, Object> seen = new HashMap<>();
            Filter capture = (rq, rs, chain) -> {
                seen.putAll(sdkAttributes((HttpServletRequest) rq));
                chain.doFilter(rq, rs);
            };
            MockHttpServletResponse resp = org.springframework.test.web.servlet.setup.MockMvcBuilders
                .standaloneSetup(behindTheAspect(new ScopedController()))
                .addFilters(
                    new AgentAdmitFilter(config(), new Answers(stub(200, OLD_AGENT)), r -> "write:payments", money),
                    credentialBecomes(replaced),
                    new AgentAdmitFilter(config(), second, r -> "write:payments", money),
                    capture)
                .build()
                .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/payments")
                    .header("Authorization", "Bearer ag_at_dummy_token")
                    .contentType("application/json").content("{}"))
                .andReturn().getResponse();
            assertEquals(401, resp.getStatus(), "credential " + replaced);
            assertEquals("invalid_token", MAPPER.readValue(resp.getContentAsString(), Map.class).get("error"));
            assertEquals(0, INVOKED.get(), "the handler does not run");
            assertEquals(0, second.calls.get(), "nothing to verify without a token");
            assertEquals(Map.of(), seen, "no confirmation, audit row, agent or scope of the first pass is passed on");
        }

        // Control: with the credential unchanged the second pass verifies and the handler runs.
        INVOKED.set(0);
        MockHttpServletResponse ok = org.springframework.test.web.servlet.setup.MockMvcBuilders
            .standaloneSetup(behindTheAspect(new ScopedController()))
            .addFilters(
                new AgentAdmitFilter(config(), new Answers(stub(200, OLD_AGENT)), r -> "write:payments", money),
                new AgentAdmitFilter(config(), new Answers(stub(200, OLD_AGENT)), r -> "write:payments", money))
            .build()
            .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/payments")
                .header("Authorization", "Bearer ag_at_dummy_token")
                .contentType("application/json").content("{}"))
            .andReturn().getResponse();
        assertEquals(201, ok.getStatus());
        assertEquals(1, INVOKED.get());
    }

    /**
     * A fresh request without an agent token and without any SDK state is
     * passed on as it is (same request object, no attribute written).
     */
    @Test
    void aFreshRequestWithoutATokenIsPassedOnUntouched() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/things");
        req.setAttribute("app.own", "kept");
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), new Answers(stub(200, NEW_AGENT)), r -> "read:things",
            AgentAdmitFilter.Options.defaults()).doFilter(req, new MockHttpServletResponse(), chain);
        assertSame(req, chain.getRequest());
        assertEquals("kept", req.getAttribute("app.own"));
        assertEquals(Map.of(), sdkAttributes(req));
    }

    /**
     * What a REFUSED agent pass wrote about itself (its route scope, its
     * money error; for CallerConsentFilter the external-agent class) is
     * agent state too: a later pass of AgentAdmitFilter without an agent
     * token removes it.
     */
    @Test
    void whatARefusedAgentPassWroteAboutItselfIsGoneOnceTheCredentialIs() throws Exception {
        String[] authorization = {"Bearer ag_at_old_token"};
        MockHttpServletRequest req = request(authorization);
        MockFilterChain refused = new MockFilterChain();
        new AgentAdmitFilter(config(), new Answers(stub(200, OLD_AGENT)), r -> "write:payments",
            AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> { throw new IllegalStateException("boom"); }))
            .doFilter(req, new MockHttpServletResponse(), refused);
        assertNull(refused.getRequest());
        assertEquals(Set.of(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE, AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE),
            sdkAttributes(req).keySet(), "the refused pass keeps what it wrote about itself");

        authorization[0] = null;
        MockFilterChain passedOn = new MockFilterChain();
        new AgentAdmitFilter(config(), new Answers(stub(200, NEW_AGENT)), r -> "write:payments",
            AgentAdmitFilter.Options.defaults()).doFilter(req, new MockHttpServletResponse(), passedOn);
        assertNotNull(passedOn.getRequest());
        assertEquals(Map.of(), sdkAttributes(req));

        // CallerConsentFilter refused the agent (consent denied): only its class is on the request.
        authorization[0] = "Bearer ag_at_old_token";
        MockHttpServletRequest other = request(authorization);
        String denied = OLD_AGENT.replace("\"granted\":true", "\"granted\":false");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new CallerConsentFilter(config(), new Answers(stub(200, denied)), null, CallerConsentFilter.Options.defaults())
            .doFilter(other, resp, new MockFilterChain());
        assertEquals(403, resp.getStatus());
        assertEquals(Map.of("agentadmit.callerClass", "external_agent"), sdkAttributes(other));
        authorization[0] = null;
        new AgentAdmitFilter(config(), new Answers(stub(200, NEW_AGENT)), r -> "write:payments",
            AgentAdmitFilter.Options.defaults()).doFilter(other, new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(Map.of(), sdkAttributes(other));
    }

    // ---- Second read 15 ----

    /**
     * A subclass that overrides the public classifier still decides the
     * class of a request without an agent token: the request is processed
     * as the class the override returns (here in-app AI, the ledger asked
     * and its refusal honored), never as a human session under another
     * name. A result no such request can have is refused.
     */
    @Test
    void anOverriddenClassifyCallerDecidesTheClassOfARequestWithoutAToken() throws Exception {
        String[] returned = {"in_app_ai"};
        AtomicInteger hostedCalls = new AtomicInteger();
        java.util.function.Function<Boolean, CallerConsentFilter> overriding = granted -> new CallerConsentFilter(
                config(),
                new Answers(stub(200, NEW_AGENT)) {
                    @Override HttpResponse<String> sendIntrospectionRequest(String t, VerifyTelemetry v) {
                        hostedCalls.incrementAndGet();
                        return super.sendIntrospectionRequest(t, v);
                    }
                },
                new Ledger(stub(200, verdict("in_app_ai", granted))),
                new CallerConsentFilter.Options(r -> "user_9", null, null, null, false)) {
            @Override public String classifyCaller(HttpServletRequest request) { return returned[0]; }
        };

        // Denied by the ledger: 403, not the human deferral.
        String[] none = {null};
        MockHttpServletRequest req = request(none);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        overriding.apply(false).doFilter(req, resp, chain);
        assertNull(chain.getRequest(), "the in-app AI path was taken and the ledger said no");
        assertEquals(403, resp.getStatus());
        assertEquals("consent_not_granted", MAPPER.readValue(resp.getContentAsString(), Map.class).get("error"));
        assertEquals("in_app_ai", req.getAttribute("agentadmit.callerClass"));

        // Granted: processed and published as the class the override returned.
        req = request(none);
        chain = new MockFilterChain();
        overriding.apply(true).doFilter(req, new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest());
        assertEquals("in_app_ai", req.getAttribute("agentadmit.authType"));
        assertEquals("in_app_ai", req.getAttribute("agentadmit.callerClass"));

        // A class a request without an agent token cannot have: refused, nothing asked, nothing published.
        for (String wrong : new String[] {"external_agent", "service_account", null}) {
            returned[0] = wrong;
            req = request(none);
            resp = new MockHttpServletResponse();
            chain = new MockFilterChain();
            overriding.apply(true).doFilter(req, resp, chain);
            assertNull(chain.getRequest(), wrong + ": not passed on as a human session");
            assertEquals(500, resp.getStatus(), String.valueOf(wrong));
            assertEquals("server_error", MAPPER.readValue(resp.getContentAsString(), Map.class).get("error"));
            assertEquals(Map.of(), sdkAttributes(req), String.valueOf(wrong));
        }
        assertEquals(0, hostedCalls.get(), "no credential that is not an agent token is sent to the hosted service");

        // An agent token is verified as an external agent whatever the override returns.
        returned[0] = "human_session";
        String[] agent = {"Bearer ag_at_new_token"};
        req = request(agent);
        chain = new MockFilterChain();
        overriding.apply(true).doFilter(req, new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest());
        assertEquals(1, hostedCalls.get(), "verified");
        assertEquals("agent", req.getAttribute("agentadmit.authType"));
        assertEquals("external_agent", req.getAttribute("agentadmit.callerClass"));
    }

    /** Where Spring MVC has the request when it dispatches the result of an asynchronous handler. */
    private static MockHttpServletRequest resultDispatch(MockHttpServletRequest req) throws Exception {
        req.setAsyncSupported(true);
        org.springframework.web.context.request.async.WebAsyncManager manager =
            org.springframework.web.context.request.async.WebAsyncUtils.getAsyncManager(req);
        manager.setAsyncWebRequest(new org.springframework.web.context.request.async.StandardServletAsyncWebRequest(
            req, new MockHttpServletResponse()));
        org.springframework.web.context.request.async.DeferredResult<String> result =
            new org.springframework.web.context.request.async.DeferredResult<>();
        manager.startDeferredResultProcessing(result);
        result.setResult("done");
        assertTrue(manager.hasConcurrentResult());
        req.setDispatcherType(jakarta.servlet.DispatcherType.ASYNC);
        return req;
    }

    /** Two instances a subclass declares equal. */
    private static class EqualAgentAdmitFilter extends AgentAdmitFilter {
        EqualAgentAdmitFilter(IntrospectionClient client) {
            super(config(), client, r -> "write:payments", AgentAdmitFilter.Options.defaults());
        }
        @Override public boolean equals(Object o) { return o instanceof EqualAgentAdmitFilter; }
        @Override public int hashCode() { return 1; }
    }

    private static class EqualCallerConsentFilter extends CallerConsentFilter {
        EqualCallerConsentFilter(IntrospectionClient client) {
            super(config(), client, null, new CallerConsentFilter.Options(null, null, "write:payments", null, false));
        }
        @Override public boolean equals(Object o) { return o instanceof EqualCallerConsentFilter; }
        @Override public int hashCode() { return 1; }
    }

    /**
     * The result dispatch is passed on without a verify only by the INSTANCE
     * that accepted the call: another instance that equals it by value
     * verifies.
     */
    @Test
    void anEqualButDistinctInstanceDoesNotOwnAnotherInstancesAcceptance() throws Exception {
        for (String kind : List.of("AgentAdmitFilter", "CallerConsentFilter")) {
            Answers first = new Answers(stub(200, OLD_AGENT));
            Answers second = new Answers(stub(200, OLD_AGENT));
            Filter accepting = kind.equals("AgentAdmitFilter")
                ? new EqualAgentAdmitFilter(first) : new EqualCallerConsentFilter(first);
            Filter other = kind.equals("AgentAdmitFilter")
                ? new EqualAgentAdmitFilter(second) : new EqualCallerConsentFilter(second);
            assertEquals(accepting, other, kind + ": equal by value");
            assertNotSame(accepting, other);

            String[] authorization = {"Bearer ag_at_old_token"};
            MockHttpServletRequest req = request(authorization);
            MockFilterChain chain = new MockFilterChain();
            accepting.doFilter(req, new MockHttpServletResponse(), chain);
            assertNotNull(chain.getRequest(), kind);
            assertEquals(1, first.calls.get(), kind);

            resultDispatch(req);
            accepting.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
            assertEquals(1, first.calls.get(), kind + ": the accepting instance passes its own result dispatch on");
            other.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
            assertEquals(1, second.calls.get(), kind + ": another instance verifies, equal or not");
        }
    }

    // ---- J4: the generic error bodies of both filters are JSON ----

    @Test
    void aHostedDescriptionWithALineBreakABackslashOrNullIsAnsweredAsValidJson() throws Exception {
        List<String> descriptions = new ArrayList<>(List.of("line one\nline two", "back\\slash", "a \"quoted\" word"));
        descriptions.add(null);
        for (String description : descriptions) {
            Map<String, Object> hostedBody = new LinkedHashMap<>();
            hostedBody.put("active", false);
            hostedBody.put("error", "invalid_token");
            hostedBody.put("error_description", description);
            String hosted = MAPPER.writeValueAsString(hostedBody);
            String[] authorization = {"Bearer ag_at_dummy_token"};
            Map<String, Filter> filters = new LinkedHashMap<>();
            filters.put("AgentAdmitFilter", new AgentAdmitFilter(config(), new Answers(stub(401, hosted)),
                r -> "write:payments", AgentAdmitFilter.Options.defaults()));
            filters.put("CallerConsentFilter", new CallerConsentFilter(config(), new Answers(stub(401, hosted)),
                null, CallerConsentFilter.Options.defaults()));
            for (Map.Entry<String, Filter> entry : filters.entrySet()) {
                MockHttpServletResponse resp = new MockHttpServletResponse();
                MockFilterChain chain = new MockFilterChain();
                entry.getValue().doFilter(request(authorization), resp, chain);
                String where = entry.getKey() + " / " + description;
                assertNull(chain.getRequest(), where);
                assertEquals(401, resp.getStatus(), where);
                Map<?, ?> body = MAPPER.readValue(resp.getContentAsString(), Map.class);
                assertEquals("invalid_token", body.get("error"), where);
                assertEquals(description != null ? description : "Token validation failed",
                    body.get("error_description"), where);
            }
        }
    }
}
