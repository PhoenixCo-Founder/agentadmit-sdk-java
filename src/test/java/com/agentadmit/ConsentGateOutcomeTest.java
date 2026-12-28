package com.agentadmit;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.net.ssl.SSLSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The consent filter alone and in front of the scope filter (2.1.0): one
 * verify per call, one outcome report per verified call, a named scope group
 * always asked for, and nothing shared with any other call.
 */
class ConsentGateOutcomeTest {

    private static final String SCOPE = "write:x";
    private static final String GRANTED = "{\"granted\":true,\"source\":\"setting\"}";
    private static final String DENIED = "{\"granted\":false,\"source\":\"setting\"}";

    /** What the hosted service answers and what it was asked. */
    private final Hosted hosted = new Hosted();
    private final Verifier client = new Verifier(hosted);
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private static class Hosted {
        String inline = GRANTED;
        String user = "u1";
        String scopes = "\"" + SCOPE + "\",\"other:x\"";
        Runnable afterFirst = () -> { };
        String group = GRANTED;
        int groupStatus = 200;
        int outcomeStatus = 201;
        final List<VerifyTelemetry> verifies = new ArrayList<>();
        final List<Map<?, ?>> checks = new ArrayList<>();
        final List<String> outcomes = new ArrayList<>();
    }

    private static AgentAdmitConfig config() {
        AgentAdmitConfig c = new AgentAdmitConfig();
        c.setApiKey("aa_test_dummy");
        c.setAppId("app_test");
        return c;
    }

    private static HttpResponse<String> stub(int status, String body) {
        HttpHeaders headers = HttpHeaders.of(Map.of(), (a, b) -> true);
        return new HttpResponse<>() {
            @Override public int statusCode() { return status; }
            @Override public HttpRequest request() { return null; }
            @Override public Optional<HttpResponse<String>> previousResponse() { return Optional.empty(); }
            @Override public HttpHeaders headers() { return headers; }
            @Override public String body() { return body; }
            @Override public Optional<SSLSession> sslSession() { return Optional.empty(); }
            @Override public URI uri() { return URI.create("https://agentadmit.example/"); }
            @Override public HttpClient.Version version() { return HttpClient.Version.HTTP_1_1; }
        };
    }

    private static class Verifier extends IntrospectionClient {
        final Hosted hosted;
        Verifier(Hosted hosted) { super(config()); this.hosted = hosted; }
        @Override HttpResponse<String> sendIntrospectionRequest(String token, VerifyTelemetry telemetry) {
            hosted.verifies.add(telemetry);
            if (hosted.verifies.size() == 2) hosted.afterFirst.run();
            return stub(200, "{\"active\":true,\"user_id\":\"" + hosted.user + "\",\"connection_id\":\"c1\",\"scopes\":["
                + hosted.scopes + "],\"audit_row_id\":\"row-" + hosted.verifies.size() + "\""
                + (hosted.inline == null ? "" : ",\"consent\":" + hosted.inline) + "}");
        }
        @Override HttpResponse<String> sendOutcomeRequest(String row, Outcome outcome, StatusClass statusClass) {
            hosted.outcomes.add(row + " " + outcome.wireValue() + " " + statusClass.wireValue());
            return stub(hosted.outcomeStatus, "{\"outcome_row_id\":\"o1\",\"outcome\":\"executed\"}");
        }
        @Override void sleepBeforeRetry(long ms) { }
    }

    private ConsentClient ledger() {
        return new ConsentClient(config()) {
            @Override HttpResponse<String> sendConsentRequest(HttpRequest request) throws Exception {
                hosted.checks.add(new ObjectMapper().readValue(bodyOf(request), Map.class));
                return stub(hosted.groupStatus, hosted.group);
            }
        };
    }

    private static String bodyOf(HttpRequest request) throws Exception {
        var sent = new java.util.concurrent.CompletableFuture<String>();
        request.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<>() {
            private final StringBuilder text = new StringBuilder();
            @Override public void onSubscribe(java.util.concurrent.Flow.Subscription s) { s.request(Long.MAX_VALUE); }
            @Override public void onNext(java.nio.ByteBuffer b) {
                text.append(java.nio.charset.StandardCharsets.UTF_8.decode(b));
            }
            @Override public void onError(Throwable t) { sent.completeExceptionally(t); }
            @Override public void onComplete() { sent.complete(text.toString()); }
        });
        return sent.get(5, java.util.concurrent.TimeUnit.SECONDS);
    }

    private static CallerConsentFilter.Options options(String scope, String group) {
        return new CallerConsentFilter.Options(null, null, scope, group, false);
    }

    private CallerConsentFilter consent(CallerConsentFilter.Options options) {
        return new CallerConsentFilter(config(), client, ledger(), options);
    }

    private CallerConsentFilter consent() {
        return consent(options(SCOPE, null).withOutcomeReporting());
    }

    private CallerConsentFilter quietConsent() {
        return consent(options(SCOPE, null));
    }

    private AgentAdmitFilter scope(String scope, AgentAdmitFilter.Options options) {
        return new AgentAdmitFilter(config(), client, r -> scope, options);
    }

    private AgentAdmitFilter scope() {
        return scope(SCOPE, AgentAdmitFilter.Options.withOutcomeReporting());
    }

    private static MockHttpServletRequest call() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/x");
        request.addHeader("Authorization", "Bearer ag_at_one");
        return request;
    }

    private static FilterChain answer(int status) {
        return (req, res) -> ((HttpServletResponse) res).setStatus(status);
    }

    /** The filters in order, then the handler. */
    private static FilterChain chain(FilterChain handler, Filter... filters) {
        FilterChain next = handler;
        for (int i = filters.length - 1; i >= 0; i--) {
            Filter filter = filters[i];
            FilterChain rest = next;
            next = (req, res) -> filter.doFilter(req, res, rest);
        }
        return next;
    }

    private void run(FilterChain handler, Filter... filters) throws Exception {
        chain(handler, filters).doFilter(call(), response);
    }

    // --- the report ---------------------------------------------------------

    @ParameterizedTest
    @CsvSource({"200,executed 2xx", "302,executed 3xx", "404,failed 4xx", "499,failed 4xx", "500,unknown 5xx", "599,unknown 5xx"})
    void bothFiltersReportTheStatus(int status, String expected) throws Exception {
        run(answer(status), consent());
        run(answer(status), scope());
        assertEquals(List.of("row-1 " + expected, "row-2 " + expected), hosted.outcomes);
    }

    @Test
    void aStatusOutsideHttpIsNoOutcome() {
        assertNull(IntrospectionClient.Outcome.fromStatusCode(99));
        assertNull(IntrospectionClient.Outcome.fromStatusCode(600));
        assertEquals(IntrospectionClient.Outcome.EXECUTED, IntrospectionClient.Outcome.fromStatusCode(100));
        assertEquals(IntrospectionClient.Outcome.FAILED, IntrospectionClient.Outcome.fromStatusCode(400));
    }

    @Test
    void theConsentFilterReportsOnlyWhenAsked() throws Exception {
        assertFalse(CallerConsentFilter.Options.defaults().reportOutcomeAfterResponse());
        run(answer(200), quietConsent());
        assertEquals(List.of(), hosted.outcomes);
    }

    @Test
    void outcomeReportingKeepsEveryOtherOption() {
        var plain = new CallerConsentFilter.Options(r -> "u", r -> "in_app_ai", "s", "g", true);
        assertEquals(new CallerConsentFilter.Options(plain.resolveDataOwnerId(), plain.classifyNonAgent(), "s", "g", true, true),
            plain.withOutcomeReporting());
    }

    @Test
    void anExceptionOrAnAsyncHandlerIsNotReported() throws Exception {
        assertThrows(ServletException.class,
            () -> run((req, res) -> { throw new ServletException("x"); }, consent()));
        run((req, res) -> {
            ((MockHttpServletRequest) ((jakarta.servlet.ServletRequestWrapper) req).getRequest()).setAsyncSupported(true);
            req.startAsync();
        }, consent());
        assertEquals(2, hosted.verifies.size());
        assertEquals(List.of(), hosted.outcomes);
    }

    @Test
    void aRefusedCallAndAPersonsCallAreNotReported() throws Exception {
        hosted.inline = DENIED;
        run(answer(200), consent());
        assertEquals(403, response.getStatus());
        MockHttpServletRequest person = new MockHttpServletRequest("POST", "/x");
        person.addHeader("Authorization", "Bearer session");
        chain(answer(200), consent(), scope()).doFilter(person, new MockHttpServletResponse());
        assertEquals(List.of(), hosted.outcomes);
    }

    @Test
    void aFailedReportChangesNothingForTheApp() throws Exception {
        hosted.outcomeStatus = 500;
        run(answer(201), consent());
        assertEquals(201, response.getStatus());
        assertEquals(1, hosted.outcomes.size());
    }

    // --- one verify, one report ---------------------------------------------

    @ParameterizedTest
    @CsvSource({"true,true,1", "true,false,1", "false,true,1", "false,false,0"})
    void bothFiltersOnOneRouteVerifyAndReportOnce(boolean outer, boolean inner, int reports) throws Exception {
        run(answer(200), outer ? consent() : quietConsent(),
            scope(SCOPE, inner ? AgentAdmitFilter.Options.withOutcomeReporting() : null));
        assertEquals(1, hosted.verifies.size());
        assertEquals(reports == 1 ? List.of("row-1 executed 2xx") : List.of(), hosted.outcomes);
    }

    @Test
    void theHandlerReadsTheConsentFiltersAttributesBehindBoth() throws Exception {
        AgentAdmitFilter scopeFilter = scope(SCOPE, AgentAdmitFilter.Options.withActionSummary((r, b) -> "x").forScopes(Set.of("pay:x")));
        Filter meddler = (req, res, next) -> {
            ((List<?>) req.getAttribute("agentadmit.scopes")).clear();
            ((Map<?, ?>) req.getAttribute("agentadmit.consent")).clear();
            req.setAttribute("agentadmit.userId", "someone else");
            next.doFilter(req, res);
        };
        run((req, res) -> {
            assertEquals("agent", req.getAttribute("agentadmit.authType"));
            assertEquals("u1", req.getAttribute("agentadmit.userId"));
            assertEquals(List.of(SCOPE, "other:x"), req.getAttribute("agentadmit.scopes"));
            assertEquals("external_agent", req.getAttribute("agentadmit.callerClass"));
            assertEquals(Boolean.TRUE, ((Map<?, ?>) req.getAttribute("agentadmit.consent")).get("granted"));
            assertEquals("row-1", req.getAttribute("agentadmit.auditRowId"));
            assertEquals(SCOPE, req.getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE));
            assertEquals(SCOPE, req.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE));
            assertEquals(Set.of("pay:x"), req.getAttribute(AgentAdmitFilter.ACTION_BODY_SCOPES_ATTRIBUTE));
            ((HttpServletResponse) res).setStatus(200);
        }, consent(), meddler, scopeFilter, meddler, scopeFilter);
        assertEquals(1, hosted.verifies.size());
        assertEquals(200, response.getStatus());
    }

    @Test
    void nestedVerdictValuesAreCopiedToo() throws Exception {
        hosted.inline = "{\"granted\":true,\"map\":{\"a\":{\"b\":1}},\"list\":[[1]]}";
        Filter meddler = (req, res, next) -> {
            Map<?, ?> verdict = (Map<?, ?>) req.getAttribute("agentadmit.consent");
            ((Map<?, ?>) verdict.get("map")).clear();
            ((List<?>) ((List<?>) verdict.get("list")).get(0)).clear();
            next.doFilter(req, res);
        };
        run((req, res) -> assertEquals(Map.of("granted", true, "map", Map.of("a", Map.of("b", 1)), "list", List.of(List.of(1))),
            req.getAttribute("agentadmit.consent")), consent(), meddler, scope(), meddler, scope());
        assertEquals(1, hosted.verifies.size());
    }

    @Test
    void aFilterThatNamesNoScopeGoesByTheConsentFiltersCall() throws Exception {
        run((req, res) -> assertNull(req.getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE)),
            consent(), new AgentAdmitFilter(config(), client));
        assertEquals(1, hosted.verifies.size());
    }

    @Test
    void anotherScopeIsAnotherCallWithItsOwnReport() throws Exception {
        run(answer(200), consent(), scope("other:x", AgentAdmitFilter.Options.withOutcomeReporting()));
        assertEquals(List.of(SCOPE, "other:x"), hosted.verifies.stream().map(VerifyTelemetry::scopeUsed).toList());
        assertEquals(List.of("row-2 executed 2xx", "row-1 executed 2xx"), hosted.outcomes);
    }

    /** What a scope filter's own answer says, and how the call ends before any word about scopes. */
    @ParameterizedTest
    @CsvSource({"u2,true,true,401,invalid_token", "u2,true,false,401,invalid_token",
        "u1,false,true,403,consent_not_granted", "u1,false,false,403,consent_not_granted"})
    void aFilterBehindTheConsentFilterEndsTheCall(String user, boolean granted, boolean holdsScope,
                                                  int status, String error) throws Exception {
        for (DispatcherType kind : List.of(DispatcherType.REQUEST, DispatcherType.FORWARD)) {
            hosted.verifies.clear();
            hosted.user = "u1";
            hosted.inline = GRANTED;
            hosted.scopes = "\"" + SCOPE + "\",\"other:x\"";
            hosted.afterFirst = () -> {
                hosted.user = user;
                hosted.inline = granted ? GRANTED : DENIED;
                if (!holdsScope) hosted.scopes = "";
            };
            MockHttpServletRequest request = call();
            MockHttpServletResponse said = new MockHttpServletResponse();
            AgentAdmitFilter behind = scope("other:x", AgentAdmitFilter.Options.withOutcomeReporting());
            chain((req, res) -> {
                request.setDispatcherType(kind);
                if (kind == DispatcherType.FORWARD) request.setRequestURI("/other");
                behind.doFilter(req, res, (q, r) -> fail("the refused call reached the app"));
                assertNull(req.getAttribute("agentadmit.authType"));
                assertNull(req.getAttribute("agentadmit.scopes"));
            }, consent(options(null, "g"))).doFilter(request, said);
            assertEquals(status, said.getStatus());
            assertTrue(said.getContentAsString().contains("\"" + error + "\""), said.getContentAsString());
            assertFalse(said.getContentAsString().contains("scope"), said.getContentAsString());
            assertEquals(List.of(true, true), hosted.verifies.stream().map(VerifyTelemetry::consentFirst).toList());
            assertEquals(List.of(), hosted.outcomes);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {GRANTED, ""})
    void aFilterBehindKeepsTheClassAndTheGroupsVerdict(String later) throws Exception {
        hosted.group = "{\"granted\":true,\"source\":\"scope_setting\"}";
        hosted.afterFirst = () -> hosted.inline = later.isEmpty() ? null : later;
        Filter meddler = (req, res, next) -> {
            ((Map<?, ?>) req.getAttribute("agentadmit.consent")).clear();
            req.setAttribute("agentadmit.callerClass", "human_session");
            next.doFilter(req, res);
        };
        run((req, res) -> {
            assertEquals("external_agent", req.getAttribute("agentadmit.callerClass"));
            assertEquals("scope_setting", ((Map<?, ?>) req.getAttribute("agentadmit.consent")).get("source"));
            assertEquals("row-3", req.getAttribute("agentadmit.auditRowId"));
        }, consent(options(null, "g")), meddler, scope(), meddler, scope("other:x", null));
        assertEquals(List.of(true, true, true), hosted.verifies.stream().map(VerifyTelemetry::consentFirst).toList());
    }

    /** A forward is another call: held to the consent, also by the second filter there, but it reads no verdict of the first. */
    @Test
    void everyFilterOfAForwardIsHeldToTheConsent() throws Exception {
        MockHttpServletRequest request = call();
        chain((req, res) -> {
            request.setDispatcherType(DispatcherType.FORWARD);
            request.setRequestURI("/other");
            chain((q, r) -> assertNull(q.getAttribute("agentadmit.consent")), scope(), scope("other:x", null)).doFilter(req, res);
        }, quietConsent()).doFilter(request, response);
        assertEquals(List.of(true, true, true), hosted.verifies.stream().map(VerifyTelemetry::consentFirst).toList());
    }

    /** Neither a refused pass nor one with another credential ends what the consent filter in front stands for. */
    @Test
    void aRefusedPassLeavesTheNextOneHeldToTheConsent() throws Exception {
        hosted.afterFirst = () -> hosted.inline = DENIED;
        MockHttpServletRequest request = call();
        AgentAdmitFilter behind = scope("other:x", null);
        FilterChain never = (q, r) -> fail("the refused call reached the app");
        chain((req, res) -> {
            request.setDispatcherType(DispatcherType.INCLUDE);
            behind.doFilter(req, new MockHttpServletResponse(), never);
            request.removeHeader("Authorization");
            request.addHeader("Authorization", "Bearer ag_at_two");
            behind.doFilter(req, new MockHttpServletResponse(), answer(200));
            quietConsent().doFilter(req, new MockHttpServletResponse(), never);
            hosted.inline = GRANTED;
            quietConsent().doFilter(req, new MockHttpServletResponse(), answer(200));
            hosted.inline = DENIED;
            request.removeHeader("Authorization");
            request.addHeader("Authorization", "Bearer ag_at_one");
            MockHttpServletResponse last = new MockHttpServletResponse();
            behind.doFilter(req, last, never);
            assertEquals(403, last.getStatus());
        }, quietConsent()).doFilter(request, response);
        assertEquals(List.of(true, true, false, true, true, true),
            hosted.verifies.stream().map(VerifyTelemetry::consentFirst).toList());
        assertNull(request.getAttribute(ConsentedCall.FRONT_ATTRIBUTE));
    }

    @Test
    void nothingChangesForAnotherTokenOrAfterTheCall() throws Exception {
        hosted.afterFirst = () -> { hosted.inline = DENIED; hosted.user = "u2"; };
        MockHttpServletRequest request = call();
        boolean[] ran = new boolean[2];
        chain((req, res) -> {
            request.removeHeader("Authorization");
            request.addHeader("Authorization", "Bearer ag_at_two");
            scope().doFilter(req, res, (q, r) -> ran[0] = q.getAttribute("agentadmit.callerClass") == null);
            request.removeHeader("Authorization");
            request.addHeader("Authorization", "Bearer ag_at_one");
        }, quietConsent()).doFilter(request, response);
        MockHttpServletRequest after = call();
        Object[] kept = new Object[1];
        chain((req, res) -> kept[0] = req.getAttribute(ConsentedCall.FRONT_ATTRIBUTE), quietConsentGranting()).doFilter(after, response);
        after.setAttribute(ConsentedCall.FRONT_ATTRIBUTE, kept[0]);
        scope().doFilter(after, response, (q, r) -> ran[1] = true);
        assertArrayEquals(new boolean[] {true, true}, ran);
        assertEquals(List.of(true, false, true, false), hosted.verifies.stream().map(VerifyTelemetry::consentFirst).toList());
    }

    private CallerConsentFilter quietConsentGranting() {
        hosted.inline = GRANTED;
        return quietConsent();
    }

    @Test
    void aRefusalBehindTheReportingFilterIsItsFailedCall() throws Exception {
        run((req, res) -> ((HttpServletResponse) res).setStatus(403), consent());
        assertEquals(List.of("row-1 failed 4xx"), hosted.outcomes);
    }

    @Test
    void aConsentFilterWithoutAScopeDoesNotAnswerForOne() throws Exception {
        run(answer(200), consent(options(null, null)), scope());
        assertEquals(2, hosted.verifies.size());
    }

    @Test
    void aScopeThatHadToBeCutAnswersForNothing() throws Exception {
        String cut = "s".repeat(120);
        ConsentedCall[] seen = new ConsentedCall[1];
        Verifier cutting = new Verifier(hosted) {
            @Override public IntrospectionResult verify(String token, VerifyTelemetry t) {
                return new IntrospectionResult("u1", "c1", List.of(cut + "tail"), null, null, null, null, null, 0,
                    Map.of("granted", true), null, null, null, null, "row-1");
            }
        };
        new CallerConsentFilter(config(), cutting, ledger(), options(cut + "tail", null)).doFilter(call(), response,
            (req, res) -> seen[0] = (ConsentedCall) req.getAttribute(ConsentedCall.ATTRIBUTE));
        assertFalse(seen[0].answersFor(call(), cut));
        assertTrue(seen[0].answersFor(call(), null));
    }

    @Test
    void aRouteWithASummaryOrMoneyIsVerifiedByItsOwnFilter() throws Exception {
        run(answer(200), quietConsent(), scope(SCOPE, AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay Alex")));
        assertEquals(2, hosted.verifies.size());
        assertEquals("Pay Alex", hosted.verifies.get(1).actionSummary());
        run(answer(200), quietConsent(),
            scope(SCOPE, AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay Alex").forScopes(Set.of(SCOPE))));
        assertEquals(4, hosted.verifies.size());
    }

    /** Everything that makes the second filter's call a different one. */
    @ParameterizedTest
    @ValueSource(strings = {"token", "method", "path", "query", "attestation", "forward", "client", "after"})
    void nothingElseGoesByTheConsentFiltersCall(String difference) throws Exception {
        AgentAdmitFilter inner = "client".equals(difference)
            ? new AgentAdmitFilter(config(), new Verifier(hosted), r -> SCOPE) : scope(SCOPE, null);
        MockHttpServletRequest request = call();
        FilterChain change = (req, res) -> {
            switch (difference) {
                case "token" -> { request.removeHeader("Authorization"); request.addHeader("Authorization", "Bearer ag_at_two"); }
                case "method" -> request.setMethod("DELETE");
                case "path" -> request.setRequestURI("/y");
                case "query" -> request.setQueryString("a=1");
                case "attestation" -> request.addHeader(VerifyTelemetry.ACTION_ATTESTATION_HEADER, "att_1");
                case "forward" -> request.setDispatcherType(DispatcherType.FORWARD);
                default -> { }
            }
            if (!"after".equals(difference)) inner.doFilter(req, res, answer(200));
        };
        quietConsent().doFilter(request, response, change);
        if ("after".equals(difference)) inner.doFilter(request, response, answer(200));
        assertEquals(2, hosted.verifies.size());
    }

    @Test
    void aCallEndsAlsoWhenItsHandlerThrows() {
        MockHttpServletRequest request = call();
        assertThrows(ServletException.class, () -> quietConsent().doFilter(request, response,
            (req, res) -> { throw new ServletException("x"); }));
        assertNull(ConsentedCall.of(request, client, "ag_at_one"));
    }

    @Test
    void theResultDispatchOfASharedCallIsVerifiedByNoneOfItsFilters() throws Exception {
        Filter[] filters = {quietConsent(), scope(SCOPE, null), scope(SCOPE, null)};
        MockHttpServletRequest request = call();
        chain(answer(200), filters).doFilter(request, response);

        DispatchStateTest.resultDispatch(request);
        boolean[] ran = new boolean[1];
        chain((req, res) -> ran[0] = true, filters).doFilter(request, response);
        assertTrue(ran[0]);
        assertEquals(1, hosted.verifies.size());

        chain(answer(200), scope(SCOPE, null)).doFilter(request, response);
        assertEquals(2, hosted.verifies.size(), "a filter that did not share the call verifies");
        chain(answer(200), filters[1]).doFilter(request, response);
        assertEquals(3, hosted.verifies.size(), "and with it the shared call is over");
    }

    @ParameterizedTest
    @CsvSource({"REQUEST,1", "FORWARD,2", "INCLUDE,2", "ERROR,2", "ASYNC,2"})
    void bothFiltersInOneDispatch(DispatcherType kind, int verifies) throws Exception {
        MockHttpServletRequest request = call();
        request.setDispatcherType(kind);
        chain(answer(200), consent(), scope()).doFilter(request, response);
        assertEquals(verifies, hosted.verifies.size());
        assertEquals(verifies, hosted.outcomes.size());
    }

    /** The arrangement for a confirm-each-time route reached by a forward: the scope is declared once. */
    @Test
    void aForwardedCallDeclaresItsScopeOnceWhenOnlyOneFilterNamesIt() throws Exception {
        MockHttpServletRequest request = call();
        request.setDispatcherType(DispatcherType.FORWARD);
        chain(answer(200), consent(options(null, null)), scope()).doFilter(request, response);
        assertEquals(java.util.Arrays.asList(null, SCOPE),
            hosted.verifies.stream().map(VerifyTelemetry::scopeUsed).toList());
    }

    /** Both verified the call, so neither verifies its result, whatever dispatch the call was made in. */
    @ParameterizedTest
    @EnumSource(DispatcherType.class)
    void theResultOfACallMadeInAnyDispatchIsVerifiedByNeither(DispatcherType kind) throws Exception {
        Filter[] filters = {consent(options(null, null)), scope()};
        MockHttpServletRequest request = call();
        request.setDispatcherType(kind);
        chain(answer(200), filters).doFilter(request, response);
        assertEquals(2, hosted.verifies.size());

        DispatchStateTest.resultDispatch(request);
        Object[] row = new Object[1];
        chain((req, res) -> row[0] = req.getAttribute("agentadmit.auditRowId"), filters).doFilter(request, response);
        assertEquals("row-2", row[0]);
        assertEquals(2, hosted.verifies.size());
    }

    /** An include inside the call, verified by the filter behind, leaves the consent filter its part in the result. */
    @Test
    void anIncludeInsideTheCallLeavesItsResultToNeither() throws Exception {
        CallerConsentFilter gate = quietConsent();
        AgentAdmitFilter behind = scope(SCOPE, null);
        MockHttpServletRequest request = call();
        chain((req, res) -> {
            request.setDispatcherType(DispatcherType.INCLUDE);
            behind.doFilter(req, res, answer(200));
            request.setDispatcherType(DispatcherType.REQUEST);
        }, gate, behind).doFilter(request, response);
        assertEquals(2, hosted.verifies.size());

        DispatchStateTest.resultDispatch(request);
        chain(answer(200), gate, behind).doFilter(request, response);
        assertEquals(2, hosted.verifies.size());
    }

    /** However often the filters behind verified the call, the ones that accepted it leave its result alone. */
    @Test
    void aCallVerifiedAgainBehindTheConsentFilterKeepsAllWhoAcceptedIt() throws Exception {
        CallerConsentFilter gate = consent(options(null, null));
        String[] now = {SCOPE};
        AgentAdmitFilter behind = new AgentAdmitFilter(config(), client, r -> now[0]);
        AgentAdmitFilter second = scope("other:x", null);
        MockHttpServletRequest request = call();
        chain((req, res) -> {
            request.setDispatcherType(DispatcherType.INCLUDE);
            now[0] = null;
            behind.doFilter(req, res, answer(200));
            now[0] = SCOPE;
            request.setDispatcherType(DispatcherType.REQUEST);
            second.doFilter(req, res, answer(200));
        }, gate, behind).doFilter(request, response);
        assertEquals(java.util.Arrays.asList(null, SCOPE, null, "other:x"),
            hosted.verifies.stream().map(VerifyTelemetry::scopeUsed).toList());

        DispatchStateTest.resultDispatch(request);
        Object[] row = new Object[1];
        chain((req, res) -> row[0] = req.getAttribute("agentadmit.auditRowId"), gate, behind, second)
            .doFilter(request, response);
        assertEquals("row-4", row[0]);
        assertEquals(4, hosted.verifies.size());

        chain(answer(200), scope(SCOPE, null)).doFilter(request, response);
        assertEquals(5, hosted.verifies.size(), "a filter that did not accept the call verifies");
        chain(answer(200), gate).doFilter(request, response);
        assertEquals(6, hosted.verifies.size(), "and with it the call is over");
    }

    /** A pass that was refused behind the consent filter leaves nobody a part in the result. */
    @Test
    void aRefusalBehindTheConsentFilterEndsEveryPart() throws Exception {
        CallerConsentFilter gate = quietConsent();
        boolean[] refuse = {false};
        AgentAdmitFilter behind = scope(SCOPE, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> {
            if (refuse[0]) throw new IllegalStateException("no money");
            return null;
        }));
        MockHttpServletRequest request = call();
        chain((req, res) -> {
            refuse[0] = true;
            behind.doFilter(req, res, (q, r) -> org.junit.jupiter.api.Assertions.fail("the refused pass reached the app"));
            refuse[0] = false;
            assertEquals(500, ((HttpServletResponse) res).getStatus());
            assertNull(req.getAttribute(ConsentedCall.ATTRIBUTE));
            assertNull(req.getAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE));
        }, gate, behind).doFilter(request, response);
        int before = hosted.verifies.size();
        DispatchStateTest.resultDispatch(request);
        chain(answer(200), gate).doFilter(request, response);
        assertEquals(before + 1, hosted.verifies.size());
    }

    /** The recipe for a confirm-each-time route: the group here, the scope and the summary behind. */
    @Test
    void theResultOfACallBothFiltersVerifiedIsVerifiedByNeither() throws Exception {
        AgentAdmitFilter paying = scope(SCOPE, AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay Alex"));
        AgentAdmitFilter late = scope(null, null);
        Filter[] filters = {consent(options(null, "money")), paying};
        MockHttpServletRequest request = call();
        chain((req, res) -> late.doFilter(req, res, answer(200)), filters).doFilter(request, response);
        assertEquals(java.util.Arrays.asList(null, SCOPE, null),
            hosted.verifies.stream().map(VerifyTelemetry::scopeUsed).toList(), "nothing goes by the first call any more");

        hosted.verifies.clear();
        MockHttpServletRequest again = call();
        chain(answer(200), filters).doFilter(again, response);
        DispatchStateTest.resultDispatch(again);
        boolean[] ran = new boolean[1];
        chain((req, res) -> ran[0] = "row-2".equals(req.getAttribute("agentadmit.auditRowId")), filters)
            .doFilter(again, response);
        assertTrue(ran[0]);
        assertEquals(2, hosted.verifies.size());
        chain(answer(200), consent()).doFilter(again, response);
        assertEquals(3, hosted.verifies.size(), "another filter verifies");
    }

    // --- the scope group ----------------------------------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "granted | {\"granted\":true}   | 200 | 204 | 1",
        "granted | {\"granted\":false}  | 200 | 403 | 1",
        "granted | {\"granted\":\"true\"} | 200 | 503 | 1",
        "granted | {}                   | 200 | 503 | 1",
        "granted | []                   | 200 | 503 | 1",
        "granted | null                 | 200 | 503 | 1",
        "granted | {\"granted\":true}   | 302 | 503 | 1",
        "granted | {\"granted\":true}   | 500 | 503 | 1",
        "denied  | {\"granted\":true}   | 200 | 403 | 0",
        "absent  | {\"granted\":true}   | 200 | 204 | 1",
        "absent  | {\"granted\":false}  | 200 | 403 | 1",
    })
    void aNamedGroupIsAskedForAfterAnInlineGrant(String inline, String group, int groupStatus, int status, int checks)
            throws Exception {
        hosted.inline = switch (inline) { case "granted" -> GRANTED; case "denied" -> DENIED; default -> null; };
        hosted.group = group;
        hosted.groupStatus = groupStatus;
        run(answer(204), consent(options(SCOPE, "money")));
        assertEquals(status, response.getStatus());
        assertEquals(checks, hosted.checks.size());
        if (checks == 1) {
            assertEquals(Map.of("app_user_id", "u1", "caller_class", "external_agent", "scope_group", "money"),
                hosted.checks.get(0));
        }
    }

    @Test
    void withoutAGroupTheInlineGrantIsEnough() throws Exception {
        for (String none : new String[] {null, " "}) run(answer(204), consent(options(SCOPE, none)));
        assertEquals(204, response.getStatus());
        assertEquals(0, hosted.checks.size());
    }

    @Test
    void aGroupWithoutAnOwnerIsRefused() throws Exception {
        hosted.user = "";
        run(answer(204), consent(options(SCOPE, "money")));
        assertEquals(503, response.getStatus());
        assertEquals(0, hosted.checks.size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"in_app_ai", "human_session"})
    void anAnswerWithoutAVerdictIsNoAnswerForTheOtherClassesEither(String callerClass) throws Exception {
        hosted.group = "{}";
        var gate = consent(new CallerConsentFilter.Options(r -> "u1", r -> callerClass, null, null, true));
        gate.doFilter(new MockHttpServletRequest("GET", "/x"), response, answer(204));
        assertEquals(503, response.getStatus());
    }

    @Test
    void aLedgerClientOfTheAppsOwnWithoutAVerdictIsRefused() throws Exception {
        for (Map<String, Object> said : java.util.Arrays.<Map<String, Object>>asList(null, Map.of())) {
            ConsentClient own = new ConsentClient(config()) {
                @Override public Map<String, Object> checkConsent(String user, String callerClass, String group) { return said; }
            };
            MockHttpServletResponse refused = new MockHttpServletResponse();
            new CallerConsentFilter(config(), client, own, options(SCOPE, "money")).doFilter(call(), refused, answer(204));
            assertEquals(503, refused.getStatus());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "null", "{\"granted\":\"true\"}"})
    void theConsentClientItselfRefusesAnAnswerWithoutAVerdict(String said) {
        hosted.group = said;
        assertEquals(502, assertThrows(AgentAdmitException.class,
            () -> ledger().checkConsent("u1", "in_app_ai", null)).getStatusCode());
    }

    @Test
    void aSummaryOptionAloneReportsNothing() throws Exception {
        run(answer(200), scope(SCOPE, AgentAdmitFilter.Options.withActionSummary((r, b) -> "x")));
        assertEquals(1, hosted.verifies.size());
        assertEquals(List.of(), hosted.outcomes);
    }

    // --- the credential and the class ---------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"Bearer ag_at_one", "bearer ag_at_one", "Bearer  ag_at_one", "Bearer \t ag_at_one "})
    void anAgentTokenIsSeenHoweverItIsSpaced(String authorization) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/x");
        request.addHeader("Authorization", authorization);
        chain((req, res) -> assertEquals("agent", req.getAttribute("agentadmit.authType")), consent(), scope())
            .doFilter(request, response);
        assertEquals(1, hosted.verifies.size());
        assertEquals("external_agent", consent().classifyCaller(request));
        scope().doFilter(request, response, answer(200));
        assertEquals(2, hosted.verifies.size());
    }

    @Test
    void anUnknownClassIsAPersonAndLoggedOnce() throws Exception {
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(CallerConsentFilter.class);
        var log = new ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>();
        log.start();
        logger.addAppender(log);
        try {
            String[] answer = {"human_session"};
            var gate = consent(new CallerConsentFilter.Options(r -> "u1", r -> answer[0], null, null, false));
            for (String cls : new String[] {"human_session", "in_app_ai"}) {
                answer[0] = cls;
                gate.doFilter(new MockHttpServletRequest("GET", "/x"), response,
                    (req, res) -> assertEquals(cls, req.getAttribute("agentadmit.callerClass")));
            }
            assertEquals(0, log.list.size());
            for (String cls : new String[] {"robot", null}) {
                answer[0] = cls;
                gate.doFilter(new MockHttpServletRequest("GET", "/x"), response,
                    (req, res) -> assertEquals("human_session", req.getAttribute("agentadmit.callerClass")));
            }
            assertEquals(1, log.list.size());
            assertTrue(log.list.get(0).getFormattedMessage().contains("classifyNonAgent"));
            assertFalse(log.list.get(0).getFormattedMessage().contains("robot"));
        } finally {
            logger.detachAppender(log);
        }
    }

    @Test
    void aFailedReportIsAWarning() throws Exception {
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(AgentAdmitFilter.class);
        var log = new ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>();
        log.start();
        logger.addAppender(log);
        try {
            hosted.outcomeStatus = 403;
            run(answer(200), consent());
            var warnings = log.list.stream().filter(e -> e.getLevel() == ch.qos.logback.classic.Level.WARN).toList();
            assertEquals(1, warnings.size());
            assertTrue(warnings.get(0).getFormattedMessage().contains("row-1"));
        } finally {
            logger.detachAppender(log);
        }
    }
}
