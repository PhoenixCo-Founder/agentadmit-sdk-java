package com.agentadmit;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Confirm-each-time amount, currency and payee (2.1.0): sent exactly as the
 * app gives them; a provider that throws fails the call before verify; the
 * hosted 400 invalid_fields is a typed error (filter: 500, never 401); the
 * money members ride the confirmation and decline blocks only when strings;
 * the body is bounded before it is buffered and never passed on in part.
 */
class ActionMoneyTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String ACTIVE_BODY =
        "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"write:payments\"],\"agent_label\":\"Test Agent\"}";

    private static final String CONFIRMATION_BASE =
        "\"action_session_id\":\"asess_abc\","
            + "\"action_session_url\":\"https://agentadmit.com/confirm/action/asess_abc\","
            + "\"expires_at\":\"2026-09-02T18:30:00.000Z\","
            + "\"scope\":\"write:payments\",\"method\":\"POST\",\"endpoint\":\"/api/payments\","
            + "\"request_digest\":\"sha256:deadbeef\",\"summary\":\"Pay Alex $50\"";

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
        return c;
    }

    private static class Capturing extends IntrospectionClient {
        final HttpResponse<String> response;
        final List<Map<String, Object>> bodies = new ArrayList<>();
        Capturing(HttpResponse<String> response) { super(config()); this.response = response; }
        @Override
        @SuppressWarnings("unchecked")
        HttpResponse<String> sendIntrospectionRequest(String token, VerifyTelemetry telemetry) {
            try {
                bodies.add(MAPPER.readValue(buildVerifyBody(token, telemetry), Map.class));
            } catch (Exception e) {
                throw new AgentAdmitException("capture failed", 500);
            }
            return response;
        }
        @Override void sleepBeforeRetry(long ms) { }
    }

    private static MockHttpServletRequest post(String body) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments");
        req.addHeader("Authorization", "Bearer ag_at_dummy_token");
        req.setContentType("application/json");
        if (body != null) req.setContent(body.getBytes(StandardCharsets.UTF_8));
        return req;
    }

    private static AgentAdmitFilter filter(Capturing client, AgentAdmitFilter.Options options) {
        return new AgentAdmitFilter(config(), client, r -> "write:payments", options);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(MockHttpServletResponse resp) throws Exception {
        return MAPPER.readValue(resp.getContentAsString(), Map.class);
    }

    @Test
    void moneyIsSentExactlyAsGiven() throws Exception {
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay alex $50")
            .withActionMoney((r, b) -> ActionMoney.of(" 50.00", "usd", " Alex Rivera "));
        MockFilterChain chain = new MockFilterChain();

        filter(client, options).doFilter(post("{\"amount\":50}"), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        Map<String, Object> body = client.bodies.get(0);
        assertEquals(" 50.00", body.get("action_amount"));
        assertEquals("usd", body.get("action_currency"));
        assertEquals(" Alex Rivera ", body.get("action_payee"));
        assertEquals("Pay alex $50", body.get("action_summary"));
        assertTrue(body.containsKey("request_digest"));
    }

    @Test
    void noPayeeLeavesTheKeyOutAndEmptyPayeeIsSent() throws Exception {
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        filter(client, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("1.250", "KWD")))
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        filter(client, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("1", "JPY", "")))
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        assertFalse(client.bodies.get(0).containsKey("action_payee"));
        assertEquals("1.250", client.bodies.get(0).get("action_amount"));
        assertEquals("", client.bodies.get(1).get("action_payee"));
    }

    @Test
    void nullMeansNoMoneyAndNoOptionChangesNothing() throws Exception {
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        filter(client, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> null))
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        filter(client, AgentAdmitFilter.Options.defaults())
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        for (Map<String, Object> body : client.bodies) {
            for (String k : List.of("action_amount", "action_currency", "action_payee")) {
                assertFalse(body.containsKey(k), k);
            }
        }
        assertFalse(client.bodies.get(1).containsKey("request_digest"), "no option: body not read");
    }

    @Test
    void aThrowingProviderFailsTheCallBeforeVerify() throws Exception {
        for (ActionMoney.Provider p : List.<ActionMoney.Provider>of(
                (r, b) -> { throw new IllegalStateException("secret-token-xyz"); },
                (r, b) -> ActionMoney.of("", "USD"),
                (r, b) -> ActionMoney.of("50.00", null),
                (r, b) -> ActionMoney.of("50.00", "USD", "Al\uD800ex"))) {
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            MockFilterChain chain = new MockFilterChain();
            MockHttpServletResponse resp = new MockHttpServletResponse();
            filter(client, AgentAdmitFilter.Options.defaults().withActionMoney(p)).doFilter(post("{}"), resp, chain);
            assertEquals(500, resp.getStatus());
            assertEquals("server_error", json(resp).get("error"));
            assertEquals(AgentAdmitException.ActionMoneyOptionError.MESSAGE, json(resp).get("error_description"));
            assertFalse(resp.getContentAsString().contains("secret"), "the app's exception text never reaches the agent");
            assertNull(chain.getRequest(), "the handler does not run");
            assertTrue(client.bodies.isEmpty(), "verify is not called");
        }
        // The app's own exception is kept server side, on the request.
        RuntimeException app = new IllegalStateException("app");
        MockHttpServletRequest req = post("{}");
        filter(new Capturing(stub(200, ACTIVE_BODY)),
            AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> { throw app; }))
            .doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
        Object kept = req.getAttribute(AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE);
        assertInstanceOf(AgentAdmitException.ActionMoneyOptionError.class, kept);
        assertSame(app, ((AgentAdmitException.ActionMoneyOptionError) kept).getAppError());
    }

    @Test
    void moneyWithoutAResolvableScopeFailsBeforeVerify() throws Exception {
        for (RequiredScopeResolver resolver : List.<RequiredScopeResolver>of(
                r -> null, r -> " ", r -> { throw new IllegalStateException("no mapping"); })) {
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            MockHttpServletResponse resp = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            new AgentAdmitFilter(config(), client, resolver,
                AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("50.00", "USD")))
                .doFilter(post("{}"), resp, chain);
            assertEquals(500, resp.getStatus());
            assertEquals("server_error", json(resp).get("error"));
            assertTrue(client.bodies.isEmpty(), "nothing is sent to verify");
            assertNull(chain.getRequest());
        }
        // A call without money on such a route is unchanged.
        Capturing plain = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), plain, r -> null,
            AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> null))
            .doFilter(post("{}"), new MockHttpServletResponse(), chain);
        assertEquals(1, plain.bodies.size());
        assertNotNull(chain.getRequest());
    }

    @Test
    void aMissingStreamWithADeclaredLengthIsUnreadable() throws Exception {
        for (boolean money : new boolean[] {false, true}) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments") {
                @Override public long getContentLengthLong() { return 5; }
                @Override public jakarta.servlet.ServletInputStream getInputStream() { return null; }
            };
            req.addHeader("Authorization", "Bearer ag_at_dummy_token");
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            MockHttpServletResponse resp = new MockHttpServletResponse();
            AgentAdmitFilter.Options o = money
                ? AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("1", "USD"))
                : AgentAdmitFilter.Options.withActionSummary((r, b) -> "s");
            filter(client, o).doFilter(req, resp, new MockFilterChain());
            assertEquals(money ? 500 : 400, resp.getStatus());
            assertTrue(client.bodies.isEmpty());
        }
    }

    @Test
    void actionMoneyRefusesWhatJsonCannotCarryAndNeverRepeatsTheValue() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> new ActionMoney("50.00", "USD", "x\uDC00y"));
        assertFalse(e.getMessage().contains("x"));
        assertThrows(IllegalArgumentException.class, () -> new ActionMoney(null, "USD", null));
        assertThrows(IllegalArgumentException.class, () -> new ActionMoney("1", "", null));
        assertThrows(IllegalArgumentException.class, () -> new ActionMoney("\uD83D", "USD", null));
        assertEquals("😀", new ActionMoney("1", "USD", "😀").payee(), "a surrogate pair is fine");
    }

    @Test
    void optionErrorKeepsTheAppErrorOffTheCauseChain() {
        RuntimeException app = new RuntimeException("app");
        AgentAdmitException.ActionMoneyOptionError e = new AgentAdmitException.ActionMoneyOptionError(app);
        assertSame(app, e.getAppError());
        assertNull(e.getCause());
        assertEquals(500, e.getStatusCode());
    }

    @Test
    void hostedInvalidFieldsIsATypedErrorAndAFiveHundredNeverInvalidToken() throws Exception {
        String rejected = "{\"error\":\"invalid_request\",\"error_description\":\"action_amount must have exactly 2 decimals for USD\",\"invalid_fields\":[\"action_amount\"]}";
        Capturing client = new Capturing(stub(400, rejected));
        AgentAdmitException.ActionFieldsRejectedError err = assertThrows(
            AgentAdmitException.ActionFieldsRejectedError.class,
            () -> client.verify("ag_at_x", new VerifyTelemetry("write:payments", null, null, false, null, null, null,
                ActionMoney.of("50", "USD"))));
        assertEquals(List.of("action_amount"), err.getInvalidFields());
        assertTrue(err.getDescription().contains("decimals"));
        assertInstanceOf(AgentAdmitException.class, err, "old catch blocks still catch it");

        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter(new Capturing(stub(400, rejected)),
            AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("50", "USD")))
            .doFilter(post("{}"), resp, new MockFilterChain());
        assertEquals(500, resp.getStatus());
        assertEquals("server_error", json(resp).get("error"));
        assertEquals("The authorization service refused action field(s) action_amount",
            json(resp).get("error_description"), "the hosted free text stays with the app");
    }

    @Test
    void theSummaryIsCutBetweenCharactersInUtf16Units() {
        String a = "a".repeat(199);
        String emoji = new String(Character.toChars(0x1F600));
        for (String[] c : new String[][] {
                {a + emoji + "z", a},
                {a.substring(1) + emoji + "z", a.substring(1) + emoji},
                {emoji.repeat(150), emoji.repeat(100)},
                {a + " next", a},
                {"  Pay invoice 1042  ", "Pay invoice 1042"}}) {
            VerifyTelemetry t = new VerifyTelemetry("write:payments", null, null, false, null, null, c[0]);
            assertEquals(c[1], t.actionSummary());
            assertEquals(c[1], new VerifyTelemetry("write:payments", null, null, false, null, null, c[1]).actionSummary());
        }
    }

    @Test
    void anyOther400KeepsTheEarlierPath() {
        for (String b : List.of(
                "{\"error\":\"invalid_request\",\"invalid_fields\":[\"action_amount\",3]}",
                "{\"error\":\"invalid_request\",\"invalid_fields\":\"action_amount\"}",
                "{\"error\":\"invalid_request\",\"invalid_fields\":[]}",
                "{\"error\":\"invalid_request\",\"invalid_fields\":[\"token\"]}",
                "{\"error\":\"other\",\"invalid_fields\":[\"action_amount\"]}",
                "null", "not json")) {
            Capturing client = new Capturing(stub(400, b));
            AgentAdmitException e = assertThrows(AgentAdmitException.class, () -> client.verify("ag_at_x"));
            assertFalse(e instanceof AgentAdmitException.ActionFieldsRejectedError, b);
            assertEquals(502, e.getStatusCode(), b);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void confirmationAndDeclineCarryTheMoneyOnlyWhenStrings() throws Exception {
        String withMoney = "{\"active\":true,\"error\":\"confirmation_required\",\"confirmation\":{"
            + CONFIRMATION_BASE + ",\"amount\":\"50.00\",\"currency\":\"USD\",\"payee\":\"Alex\"}}";
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter(new Capturing(stub(200, withMoney)), AgentAdmitFilter.Options.defaults())
            .doFilter(post("{}"), resp, new MockFilterChain());
        Map<String, Object> c = (Map<String, Object>) json(resp).get("confirmation");
        assertEquals("50.00", c.get("amount"));
        assertEquals("USD", c.get("currency"));
        assertEquals("Alex", c.get("payee"));

        String mistyped = "{\"active\":true,\"error\":\"confirmation_required\",\"confirmation\":{"
            + CONFIRMATION_BASE + ",\"amount\":50,\"currency\":null}}";
        AgentAdmitException.ConfirmationRequiredDenial d = assertThrows(
            AgentAdmitException.ConfirmationRequiredDenial.class,
            () -> new Capturing(stub(200, mistyped)).verify("ag_at_x"));
        assertNull(d.getConfirmation().amount());
        assertNull(d.getConfirmation().currency());
        Map<String, Object> wire = d.getConfirmation().toWireMap();
        assertFalse(wire.containsKey("amount"));
        assertFalse(wire.containsKey("currency"));
        assertFalse(wire.containsKey("payee"));
        assertEquals(MAPPER.readValue("{" + CONFIRMATION_BASE + "}", Map.class), wire,
            "a block without money is what it was before");

        String declined = "{\"active\":true,\"error\":\"confirmation_declined\",\"declined\":{"
            + "\"action_session_id\":\"asess_abc\",\"declined_at\":\"t\",\"hold_until\":\"u\",\"scope\":\"write:payments\","
            + "\"amount\":\"50.00\",\"currency\":\"USD\",\"payee\":7}}";
        AgentAdmitException.ConfirmationDeclinedDenial dd = assertThrows(
            AgentAdmitException.ConfirmationDeclinedDenial.class,
            () -> new Capturing(stub(200, declined)).verify("ag_at_x"));
        assertEquals("50.00", dd.getDeclined().amount());
        assertEquals("USD", dd.getDeclined().currency());
        assertEquals("50.00", dd.getDeclined().toWireMap().get("amount"));
        assertEquals("USD", dd.getDeclined().toWireMap().get("currency"));
        assertNull(dd.getDeclined().payee());
        assertFalse(dd.getDeclined().toWireMap().containsKey("payee"));
    }

    @Test
    void aBodyOverTheLimitIsRefusedBeforeVerify() throws Exception {
        for (AgentAdmitFilter.Options o : List.of(
                AgentAdmitFilter.Options.withActionSummary((r, b) -> "s").withMaxBodyBytes(4),
                AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("1", "USD")).withMaxBodyBytes(4))) {
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            MockHttpServletResponse resp = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            filter(client, o).doFilter(post("12345"), resp, chain);
            assertEquals(413, resp.getStatus());
            assertEquals("request_too_large", json(resp).get("error"));
            assertTrue(client.bodies.isEmpty());
            assertNull(chain.getRequest());
        }
        Capturing ok = new Capturing(stub(200, ACTIVE_BODY));
        filter(ok, AgentAdmitFilter.Options.withActionSummary((r, b) -> "s").withMaxBodyBytes(4))
            .doFilter(post("1234"), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(1, ok.bodies.size(), "a body at the limit passes");
        assertEquals(AgentAdmitFilter.DEFAULT_MAX_ACTION_BODY_BYTES,
            AgentAdmitFilter.Options.defaults().maxBodyBytes());
    }

    /** A request whose Content-Length says more than the stream holds (cut short, or read earlier). */
    private static MockHttpServletRequest shortPost() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments") {
            @Override public long getContentLengthLong() { return 10; }
            @Override public int getContentLength() { return 10; }
        };
        req.addHeader("Authorization", "Bearer ag_at_dummy_token");
        req.setContentType("application/json");
        req.setContent("{}".getBytes(StandardCharsets.UTF_8));
        return req;
    }

    @Test
    void aShortBodyFailsLocallyNeverAPrefix() throws Exception {
        MockHttpServletRequest shortSummary = shortPost();
        Capturing c1 = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletResponse r1 = new MockHttpServletResponse();
        filter(c1, AgentAdmitFilter.Options.withActionSummary((r, b) -> "s")).doFilter(shortSummary, r1, new MockFilterChain());
        assertEquals(400, r1.getStatus());
        assertEquals("invalid_request", json(r1).get("error"));
        assertTrue(c1.bodies.isEmpty());

        MockHttpServletRequest shortMoney = shortPost();
        Capturing c2 = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletResponse r2 = new MockHttpServletResponse();
        filter(c2, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> ActionMoney.of("1", "USD")))
            .doFilter(shortMoney, r2, new MockFilterChain());
        assertEquals(500, r2.getStatus());
        assertEquals("server_error", json(r2).get("error"));
        assertTrue(c2.bodies.isEmpty());
        assertInstanceOf(AgentAdmitException.ActionMoneyOptionError.class,
            shortMoney.getAttribute(AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE));

        // A stream already taken through getReader() by an earlier filter.
        MockHttpServletRequest readEarlier = post("{}");
        readEarlier.getReader();
        Capturing c3 = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletResponse r3 = new MockHttpServletResponse();
        filter(c3, AgentAdmitFilter.Options.withActionSummary((r, b) -> "s")).doFilter(readEarlier, r3, new MockFilterChain());
        assertEquals(400, r3.getStatus());
        assertTrue(c3.bodies.isEmpty());
    }

    @Test
    void aDeclaredLengthOverTheLimitIsRefusedUnread() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments") {
            @Override public long getContentLengthLong() { return 1L << 40; }
            @Override public jakarta.servlet.ServletInputStream getInputStream() {
                throw new AssertionError("the body must not be read");
            }
        };
        req.addHeader("Authorization", "Bearer ag_at_dummy_token");
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter(client, AgentAdmitFilter.Options.withActionSummary((r, b) -> "s")).doFilter(req, resp, new MockFilterChain());
        assertEquals(413, resp.getStatus());
        assertTrue(client.bodies.isEmpty());
    }

    @Test
    void eachCallbackGetsItsOwnCopyOfTheBody() throws Exception {
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        byte[][] seen = new byte[1][];
        AgentAdmitFilter.Options o = AgentAdmitFilter.Options.withActionSummary((r, b) -> { seen[0] = b; return "s"; })
            .withActionMoney((r, b) -> { java.util.Arrays.fill(b, (byte) 'x'); return ActionMoney.of("1", "USD"); });
        MockFilterChain chain = new MockFilterChain();
        filter(client, o).doFilter(post("{\"a\":1}"), new MockHttpServletResponse(), chain);
        assertEquals("{\"a\":1}", new String(seen[0], StandardCharsets.UTF_8));
        assertEquals(VerifyTelemetry.requestDigestFor("{\"a\":1}".getBytes(StandardCharsets.UTF_8)),
            client.bodies.get(0).get("request_digest"));
        assertEquals("{\"a\":1}", new String(chain.getRequest().getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    }

    @Test
    void directCallersCannotSendMoneyWithoutTheExactScope() {
        ActionMoney m = ActionMoney.of("50.00", "USD");
        for (String scope : new String[] {null, "", "   ", "s".repeat(VerifyTelemetry.MAX_SCOPE_USED_LENGTH + 1)}) {
            assertThrows(IllegalArgumentException.class,
                () -> new VerifyTelemetry(scope, "/p", "POST", false, null, null, null, m));
            assertThrows(IllegalArgumentException.class,
                () -> VerifyTelemetry.forRequest(post("{}"), scope, null, null, m));
        }
        String atLimit = "s".repeat(VerifyTelemetry.MAX_SCOPE_USED_LENGTH);
        assertEquals(atLimit, new VerifyTelemetry(atLimit, null, null, false, null, null, null, m).scopeUsed());
        assertNull(new VerifyTelemetry(null, null, null, false, null, null, null, null).scopeUsed(),
            "without money nothing changes");

        Capturing filterClient = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletResponse resp = new MockHttpServletResponse();
        try {
            new AgentAdmitFilter(config(), filterClient, r -> "s".repeat(VerifyTelemetry.MAX_SCOPE_USED_LENGTH + 1),
                AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> m))
                .doFilter(post("{}"), resp, new MockFilterChain());
        } catch (Exception e) {
            fail(e);
        }
        assertEquals(500, resp.getStatus(), "an overlong scope is never cut to a prefix with money");
        assertTrue(filterClient.bodies.isEmpty());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aNonAsciiPayeeReachesTheAgentIntact() throws Exception {
        String body = "{\"active\":true,\"error\":\"confirmation_required\",\"confirmation\":{"
            + CONFIRMATION_BASE + ",\"amount\":\"50.00\",\"currency\":\"USD\",\"payee\":\"\u674e\u660e\"}}";
        String declined = "{\"active\":true,\"error\":\"confirmation_declined\",\"declined\":{"
            + "\"action_session_id\":\"asess_abc\",\"declined_at\":\"t\",\"hold_until\":\"u\",\"scope\":\"write:payments\","
            + "\"amount\":\"50.00\",\"currency\":\"USD\",\"payee\":\"\u674e\u660e\"}}";
        for (String[] c : new String[][] {{body, "confirmation"}, {declined, "declined"}}) {
            MockHttpServletResponse resp = new MockHttpServletResponse();
            // The mock picks UTF-8 for JSON by itself; a real container may
            // default to ISO-8859-1, so record what the filter declares.
            String[] declared = {null};
            jakarta.servlet.http.HttpServletResponseWrapper recording =
                new jakarta.servlet.http.HttpServletResponseWrapper(resp) {
                    @Override public void setContentType(String type) { declared[0] = type; super.setContentType(type); }
                };
            filter(new Capturing(stub(200, c[0])), AgentAdmitFilter.Options.defaults())
                .doFilter(post("{}"), recording, new MockFilterChain());
            assertNotNull(declared[0]);
            assertTrue(declared[0].toLowerCase(java.util.Locale.ROOT).contains("charset=utf-8"), declared[0]);
            Map<String, Object> out = MAPPER.readValue(
                new String(resp.getContentAsByteArray(), StandardCharsets.UTF_8), Map.class);
            Map<String, Object> block = (Map<String, Object>) out.get(c[1]);
            assertEquals("50.00", block.get("amount"), c[1]);
            assertEquals("USD", block.get("currency"), c[1]);
            assertEquals("\u674e\u660e", block.get("payee"), c[1]);
        }
    }

    @Test
    void anUnknownLengthBodyIsBoundedByTheLookAhead() throws Exception {
        for (int size : new int[] {4, 100}) {
            int[] read = {0};
            byte[] content = new byte[size];
            java.util.Arrays.fill(content, (byte) 'a');
            java.io.ByteArrayInputStream src = new java.io.ByteArrayInputStream(content);
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/payments") {
                @Override public long getContentLengthLong() { return -1; }
                @Override public int getContentLength() { return -1; }
                @Override public jakarta.servlet.ServletInputStream getInputStream() {
                    return new jakarta.servlet.ServletInputStream() {
                        @Override public boolean isFinished() { return src.available() == 0; }
                        @Override public boolean isReady() { return true; }
                        @Override public void setReadListener(jakarta.servlet.ReadListener l) { }
                        @Override public int read() { int b = src.read(); if (b >= 0) read[0]++; return b; }
                        @Override public int read(byte[] b, int off, int len) {
                            int n = src.read(b, off, len); if (n > 0) read[0] += n; return n;
                        }
                    };
                }
            };
            req.addHeader("Authorization", "Bearer ag_at_dummy_token");
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            boolean[] called = {false};
            MockHttpServletResponse resp = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            filter(client, AgentAdmitFilter.Options.withActionSummary((r, b) -> { called[0] = true; return "s"; })
                .withMaxBodyBytes(4)).doFilter(req, resp, chain);
            if (size == 4) {
                assertEquals(1, client.bodies.size(), "a body at the limit passes");
            } else {
                assertEquals(413, resp.getStatus());
                assertTrue(read[0] <= 5, "read at most limit + 1 bytes, read " + read[0]);
                assertFalse(called[0]);
                assertTrue(client.bodies.isEmpty());
                assertNull(chain.getRequest());
            }
        }
    }

    /** A request whose form parameters are parsed lazily from the body, as a servlet container does. */
    private static class LazyFormRequest extends MockHttpServletRequest {
        private Map<String, String[]> parsed;
        LazyFormRequest(String uri, String form) {
            super("POST", uri);
            addHeader("Authorization", "Bearer ag_at_dummy_token");
            setContentType("application/x-www-form-urlencoded");
            setContent(form.getBytes(StandardCharsets.UTF_8));
        }
        @Override public String getParameter(String name) {
            if (parsed == null) {
                parsed = new java.util.HashMap<>();
                try {
                    String raw = new String(getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    for (String pair : raw.split("&")) {
                        String[] kv = pair.split("=", 2);
                        if (kv.length == 2) parsed.put(kv[0], new String[] {kv[1]});
                    }
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
            String[] v = parsed.get(name);
            return v == null ? null : v[0];
        }
    }

    @Test
    void forScopesLeavesARouteOutsideTheSetUntouched() throws Exception {
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.withActionSummary((r, b) -> {
                calls.incrementAndGet();
                return "Pay invoice 1042";
            })
            .withActionMoney((r, b) -> { calls.incrementAndGet(); return ActionMoney.of("50.00", "USD"); })
            .forScopes(java.util.Set.of("write:payments"));
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain chain = new MockFilterChain();
        LazyFormRequest form = new LazyFormRequest("/api/orders", "note=hello&qty=2");
        new AgentAdmitFilter(config(), client, r -> "write:orders", options)
            .doFilter(form, new MockHttpServletResponse(), chain);

        assertSame(form, chain.getRequest(), "the request is passed on unwrapped");
        assertEquals("hello", ((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getParameter("note"),
            "the form parameters are still there for the controller");
        assertEquals(0, calls.get(), "neither callback runs outside the set");
        assertEquals(1, client.bodies.size());
        Map<String, Object> sent = client.bodies.get(0);
        assertEquals("write:orders", sent.get("scope_used"));
        for (String key : List.of("request_digest", "action_summary", "action_amount", "action_currency", "action_payee")) {
            assertFalse(sent.containsKey(key), key + " is not sent outside the set");
        }
    }

    @Test
    void forScopesAppliesOnARouteInTheSet() throws Exception {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD", "Alex Rivera"))
            .forScopes(java.util.Set.of("write:payments"));
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        new AgentAdmitFilter(config(), client, r -> "write:payments", options)
            .doFilter(post("{\"amount\":\"50.00\"}"), new MockHttpServletResponse(), new MockFilterChain());
        Map<String, Object> sent = client.bodies.get(0);
        assertEquals("50.00", sent.get("action_amount"));
        assertEquals("Alex Rivera", sent.get("action_payee"));
        assertNotNull(sent.get("request_digest"));
        // An unresolvable scope is outside the set: verified as with defaults, nothing read.
        Capturing none = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), none, r -> null, options)
            .doFilter(post("{}"), new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest());
        assertFalse(none.bodies.get(0).containsKey("request_digest"));
        assertFalse(none.bodies.get(0).containsKey("action_amount"));
    }

    @Test
    void forScopesRefusesAnEmptySetAndNeedsAResolver() {
        AgentAdmitFilter.Options base = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> null);
        assertThrows(IllegalArgumentException.class, () -> base.forScopes(java.util.Set.of()));
        assertThrows(IllegalArgumentException.class, () -> base.forScopes(java.util.Set.of(" ")));
        assertThrows(NullPointerException.class, () -> base.forScopes(null));
        AgentAdmitFilter.Options scoped = base.forScopes(java.util.Set.of("write:payments"));
        assertThrows(IllegalArgumentException.class,
            () -> new AgentAdmitFilter(config(), new Capturing(stub(200, ACTIVE_BODY)), null, scoped));
        // The scope set survives the other copy methods.
        assertEquals(java.util.Set.of("write:payments"), scoped.withMaxBodyBytes(1024).bodyScopes());
        assertEquals(java.util.Set.of("write:payments"),
            scoped.withActionMoney((r, b) -> null).bodyScopes());
    }

    @org.springframework.web.bind.annotation.RestController
    static class PaymentsController {
        @org.springframework.web.bind.annotation.PostMapping("/api/payments")
        @RequireScope("write:payments")
        public String pay() { return "ok"; }

        @org.springframework.web.bind.annotation.PostMapping("/api/orders")
        @RequireScope("write:orders")
        public String order() { return "ok"; }
    }

    private static org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping realMapping() {
        org.springframework.web.context.support.StaticWebApplicationContext ctx =
            new org.springframework.web.context.support.StaticWebApplicationContext();
        ctx.registerSingleton("payments", PaymentsController.class);
        ctx.refresh();
        org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping mapping =
            new org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping();
        mapping.setApplicationContext(ctx);
        mapping.afterPropertiesSet();
        return mapping;
    }

    @Test
    void anotherSpellingOfThePaymentPathResolvesTheSameScopeThroughMvc() throws Exception {
        var mapping = realMapping();
        HandlerMappingScopeResolver resolver = new HandlerMappingScopeResolver(() -> mapping);
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        for (String uri : List.of("/api/payments", "/api/payments;v=1", "/api/%70ayments")) {
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            MockHttpServletRequest req = post("{}");
            req.setRequestURI(uri);
            new AgentAdmitFilter(config(), client, resolver, options)
                .doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
            assertEquals(1, client.bodies.size(), uri);
            assertEquals("write:payments", client.bodies.get(0).get("scope_used"), uri);
            assertEquals("50.00", client.bodies.get(0).get("action_amount"), uri);
        }
        // The orders route resolves its own scope and keeps its form body.
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain chain = new MockFilterChain();
        LazyFormRequest form = new LazyFormRequest("/api/orders", "note=hello");
        new AgentAdmitFilter(config(), client, resolver, options)
            .doFilter(form, new MockHttpServletResponse(), chain);
        assertEquals("write:orders", client.bodies.get(0).get("scope_used"));
        assertFalse(client.bodies.get(0).containsKey("action_amount"));
        assertEquals("hello", ((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getParameter("note"));
    }

    private static final Object PROCEEDED = new Object();

    private static org.aspectj.lang.ProceedingJoinPoint proceeding() {
        return (org.aspectj.lang.ProceedingJoinPoint) java.lang.reflect.Proxy.newProxyInstance(
            ActionMoneyTest.class.getClassLoader(),
            new Class<?>[] {org.aspectj.lang.ProceedingJoinPoint.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "proceed" -> PROCEEDED;
                case "hashCode" -> System.identityHashCode(proxy);
                case "equals" -> proxy == args[0];
                case "toString" -> "JoinPoint";
                default -> null;
            });
    }

    /** Runs the filter with forScopes and the given resolver, then the aspect on the payment handler. */
    private static Object filterThenPaymentHandler(RequiredScopeResolver resolver, MockHttpServletResponse resp,
                                                   AgentAdmitFilter.Options options) throws Throwable {
        return filterThenPaymentHandler(resolver, resp, options, false);
    }

    private static Object filterThenPaymentHandler(RequiredScopeResolver resolver, MockHttpServletResponse resp,
                                                   AgentAdmitFilter.Options options, boolean consentInFront) throws Throwable {
        Capturing client = new Capturing(stub(200, consentInFront
            ? ACTIVE_BODY.replaceFirst("\\{", "{\"consent\":{\"caller_class\":\"external_agent\",\"granted\":true,\"source\":\"user\"},")
            : ACTIVE_BODY));
        MockFilterChain chain = new MockFilterChain();
        AgentAdmitFilter filter = new AgentAdmitFilter(config(), client, resolver, options);
        if (consentInFront) {
            ConsentClient noLedger = new ConsentClient(config()) {
                @Override
                public Map<String, Object> checkConsent(String appUserId, String callerClass, String scopeGroup) {
                    throw new AssertionError("the verify answer carries the verdict");
                }
            };
            new CallerConsentFilter(config(), client, noLedger,
                new CallerConsentFilter.Options(null, null, null, null, false))
                .doFilter(post("{}"), new MockHttpServletResponse(), (req, res) -> filter.doFilter(req, res, chain));
        } else {
            filter.doFilter(post("{}"), new MockHttpServletResponse(), chain);
        }
        assertNotNull(chain.getRequest(), "the filter passes the call on");
        org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
            new org.springframework.web.context.request.ServletRequestAttributes(
                (jakarta.servlet.http.HttpServletRequest) chain.getRequest(), resp));
        try {
            RequireScope annotation = PaymentsController.class.getMethod("pay").getAnnotation(RequireScope.class);
            return new ScopeEnforcementAspect().enforceScope(proceeding(), annotation);
        } finally {
            org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
        }
    }

    @Test
    void aPaymentHandlerReachedAfterAFailedLookupIsRefusedAtDispatch() throws Throwable {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        for (RequiredScopeResolver failed : List.<RequiredScopeResolver>of(
                r -> null, r -> { throw new IllegalStateException("no mapping yet"); }, r -> "write:orders")) {
            MockHttpServletResponse resp = new MockHttpServletResponse();
            Object result = filterThenPaymentHandler(failed, resp, options);
            assertNull(result, "the payment handler does not run");
            assertEquals(500, resp.getStatus());
            assertEquals("server_error", json(resp).get("error"));
            // The README's summary-only filter, behind an unscoped consent filter.
            MockHttpServletResponse summary = new MockHttpServletResponse();
            assertNull(filterThenPaymentHandler(failed, summary,
                AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay").forScopes(java.util.Set.of("write:payments")), true));
            assertEquals(500, summary.getStatus());
        }
        // Resolved to the payment scope: the handler runs.
        MockHttpServletResponse ok = new MockHttpServletResponse();
        assertSame(PROCEEDED, filterThenPaymentHandler(r -> "write:payments", ok, options));
        // Without forScopes the aspect is unchanged (a summary-only filter, an unresolved scope).
        MockHttpServletResponse plain = new MockHttpServletResponse();
        assertSame(PROCEEDED, filterThenPaymentHandler(r -> null, plain,
            AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay")));
    }

    @Test
    void moneyWithoutForScopesRunsOnlyTheHandlerOfTheDeclaredScope() throws Throwable {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"));
        MockHttpServletResponse resp = new MockHttpServletResponse();
        assertNull(filterThenPaymentHandler(r -> "write:orders", resp, options),
            "money verified for write:orders never runs the write:payments handler");
        assertEquals(500, resp.getStatus());
        assertSame(PROCEEDED, filterThenPaymentHandler(r -> "write:payments", new MockHttpServletResponse(), options));
        // No money on this call: the aspect is unchanged.
        assertSame(PROCEEDED, filterThenPaymentHandler(r -> "write:orders", new MockHttpServletResponse(),
            AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> null)));
    }

    @Test
    void aSecondPassOverTheSameRequestLeavesNoEarlierScopeBehind() throws Throwable {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        MockHttpServletRequest req = post("{}");
        MockFilterChain first = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, ACTIVE_BODY)), r -> "write:payments", options)
            .doFilter(req, new MockHttpServletResponse(), first);
        jakarta.servlet.http.HttpServletRequest passed = (jakarta.servlet.http.HttpServletRequest) first.getRequest();
        assertEquals("write:payments", passed.getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE));
        // The forward: same request object, the lookup now fails.
        MockFilterChain second = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, ACTIVE_BODY)), r -> null, options)
            .doFilter(passed, new MockHttpServletResponse(), second);
        jakarta.servlet.http.HttpServletRequest again = (jakarta.servlet.http.HttpServletRequest) second.getRequest();
        assertNull(again.getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE), "the earlier scope is removed");
        assertNull(again.getAttribute(AgentAdmitFilter.ACTION_MONEY_SENT_ATTRIBUTE));
        MockHttpServletResponse resp = new MockHttpServletResponse();
        org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
            new org.springframework.web.context.request.ServletRequestAttributes(again, resp));
        try {
            RequireScope annotation = PaymentsController.class.getMethod("pay").getAnnotation(RequireScope.class);
            assertNull(new ScopeEnforcementAspect().enforceScope(proceeding(), annotation));
            assertEquals(500, resp.getStatus());
        } finally {
            org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
        }
    }

    @Test
    void aSecondPassKeepsNoConfirmationOrAuditRowOfTheFirst() throws Throwable {
        String consumed = "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"write:payments\"],\"audit_row_id\":\"row_A\","
            + "\"action_confirmation\":{\"action_session_id\":\"asess_abc\",\"consumed\":true}}";
        java.util.List<String> reported = new ArrayList<>();
        class Reporting extends Capturing {
            Reporting(HttpResponse<String> r) { super(r); }
            @Override public OutcomeReport reportOutcome(String rowId, Outcome outcome, StatusClass statusClass) { reported.add(rowId); return null; }
        }
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.withOutcomeReporting();
        MockHttpServletRequest req = post("{}");
        MockFilterChain first = new MockFilterChain();
        new AgentAdmitFilter(config(), new Reporting(stub(200, consumed)), r -> "write:payments", options)
            .doFilter(req, new MockHttpServletResponse(), first);
        jakarta.servlet.http.HttpServletRequest passed = (jakarta.servlet.http.HttpServletRequest) first.getRequest();
        assertNotNull(passed.getAttribute("agentadmit.actionConfirmation"));
        assertEquals("row_A", passed.getAttribute("agentadmit.auditRowId"));
        // The forward verifies B: accepted, no confirmation, no audit row.
        MockFilterChain second = new MockFilterChain();
        new AgentAdmitFilter(config(), new Reporting(stub(200, ACTIVE_BODY)), r -> "write:payments", options)
            .doFilter(passed, new MockHttpServletResponse(), second);
        jakarta.servlet.http.HttpServletRequest again = (jakarta.servlet.http.HttpServletRequest) second.getRequest();
        assertNull(again.getAttribute("agentadmit.actionConfirmation"), "B never carries A's confirmation");
        assertNull(again.getAttribute("agentadmit.auditRowId"), "B never carries A's audit row");
        assertEquals(List.of("row_A"), reported, "only A's own pass reports against row_A, once");
    }

    @Test
    void forScopesRefusesAScopeLongerThanTheWireCap() {
        assertThrows(IllegalArgumentException.class, () -> AgentAdmitFilter.Options.defaults()
            .forScopes(java.util.Set.of("w".repeat(VerifyTelemetry.MAX_SCOPE_USED_LENGTH + 1))));
    }

    // ---- Second read 7 ----

    /** Exactly the wire cap (VerifyTelemetry.MAX_SCOPE_USED_LENGTH); a literal, because an annotation needs a constant. */
    static final String S120 = "write:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

    @org.springframework.web.bind.annotation.RestController
    static class LongScopeController {
        @org.springframework.web.bind.annotation.PostMapping("/api/long")
        @RequireScope(S120)
        public String run() { return "ok"; }
    }

    /** Runs the filter, then the aspect on the handler whose scope is S120. */
    private static Object filterThenLongScopeHandler(RequiredScopeResolver resolver, MockHttpServletResponse resp,
                                                     AgentAdmitFilter.Options options, Capturing client) throws Throwable {
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), client, resolver, options)
            .doFilter(post("{}"), new MockHttpServletResponse(), chain);
        assertNotNull(chain.getRequest(), "the filter passes the call on");
        org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
            new org.springframework.web.context.request.ServletRequestAttributes(
                (jakarta.servlet.http.HttpServletRequest) chain.getRequest(), resp));
        try {
            RequireScope annotation = LongScopeController.class.getMethod("run").getAnnotation(RequireScope.class);
            return new ScopeEnforcementAspect().enforceScope(proceeding(), annotation);
        } finally {
            org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
        }
    }

    @Test
    void aResolvedScopeThatEqualsAForScopesScopeOnlyOnceShortenedIsRefusedBeforeVerify() throws Throwable {
        assertEquals(VerifyTelemetry.MAX_SCOPE_USED_LENGTH, S120.length());
        String granted = "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"" + S120 + "\"]}";
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of(S120));
        // The resolver returns the configured scope plus a suffix: outside
        // the set as returned, equal to it once shortened for the wire. The
        // hosted service is never asked under the wrong scope.
        Capturing client = new Capturing(stub(200, granted));
        MockHttpServletResponse refused = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), client, r -> S120 + "-other", options).doFilter(post("{}"), refused, chain);
        assertEquals(0, client.bodies.size(), "no hosted call under the shortened scope");
        assertNull(chain.getRequest(), "the call is not passed on");
        assertEquals(500, refused.getStatus());
        assertEquals("server_error", json(refused).get("error"));
        assertEquals(AgentAdmitFilter.SCOPE_TOO_LONG_MESSAGE, json(refused).get("error_description"));
        // The same holds for a filter with a summary only.
        Capturing summaryOnly = new Capturing(stub(200, granted));
        MockFilterChain summaryChain = new MockFilterChain();
        new AgentAdmitFilter(config(), summaryOnly, r -> S120 + "-other",
            AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay").forScopes(java.util.Set.of(S120)))
            .doFilter(post("{}"), new MockHttpServletResponse(), summaryChain);
        assertEquals(0, summaryOnly.bodies.size());
        assertNull(summaryChain.getRequest());
        // The resolver returns the scope itself: money is sent and the handler runs.
        Capturing exact = new Capturing(stub(200, granted));
        assertSame(PROCEEDED, filterThenLongScopeHandler(r -> S120, new MockHttpServletResponse(), options, exact));
        assertEquals("50.00", exact.bodies.get(0).get("action_amount"));
        // A long scope that begins with no scope of the set is outside it:
        // verified under the shortened scope, without money, and the handler
        // of a scope in the set does not run (no declared scope is recorded).
        Capturing outside = new Capturing(stub(200, granted));
        MockHttpServletResponse aspectResp = new MockHttpServletResponse();
        assertNull(filterThenLongScopeHandler(r -> "z".repeat(130), aspectResp, options, outside));
        assertEquals("z".repeat(120), outside.bodies.get(0).get("scope_used"));
        assertFalse(outside.bodies.get(0).containsKey("action_amount"));
        assertEquals(500, aspectResp.getStatus());
        // A filter without forScopes and without money is unchanged: the
        // call is verified under the shortened scope and the handler runs,
        // and the declared scope is recorded only when it was sent whole.
        Capturing plain = new Capturing(stub(200, granted));
        assertSame(PROCEEDED, filterThenLongScopeHandler(r -> S120 + "-other", new MockHttpServletResponse(),
            AgentAdmitFilter.Options.defaults(), plain));
        assertEquals(S120, plain.bodies.get(0).get("scope_used"));
        MockFilterChain longChain = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, granted)), r -> S120 + "-other",
            AgentAdmitFilter.Options.defaults()).doFilter(post("{}"), new MockHttpServletResponse(), longChain);
        assertNull(longChain.getRequest().getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE));
        MockFilterChain exactChain = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, granted)), r -> S120,
            AgentAdmitFilter.Options.defaults()).doFilter(post("{}"), new MockHttpServletResponse(), exactChain);
        assertEquals(S120, exactChain.getRequest().getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE));
    }

    private static String activeWithRow(String rowId) {
        return "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"write:payments\"],\"audit_row_id\":\"" + rowId + "\"}";
    }

    @Test
    void aPassNestedInsideAnotherReportsItsOwnRowAndTheOuterOneItsOwn() throws Throwable {
        java.util.List<String> reported = new ArrayList<>();
        class Reporting extends Capturing {
            Reporting(HttpResponse<String> r) { super(r); }
            @Override public OutcomeReport reportOutcome(String rowId, Outcome outcome, StatusClass statusClass) { reported.add(rowId); return null; }
        }
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.withOutcomeReporting();
        AgentAdmitFilter inner = new AgentAdmitFilter(config(), new Reporting(stub(200, activeWithRow("row_B"))),
            r -> "write:payments", options);
        // The forward happens INSIDE the outer pass's chain, on the same request.
        jakarta.servlet.FilterChain forwards = (rq, rs) -> inner.doFilter(rq, rs, new MockFilterChain());
        new AgentAdmitFilter(config(), new Reporting(stub(200, activeWithRow("row_A"))), r -> "write:payments", options)
            .doFilter(post("{}"), new MockHttpServletResponse(), forwards);
        assertEquals(List.of("row_B", "row_A"), reported, "B reports its row, then A its own, once each");
    }

    /** Records every outcome report as {@code row:OUTCOME}. */
    private static class Reporting extends Capturing {
        final java.util.List<String> reported = new ArrayList<>();
        Reporting(HttpResponse<String> r) { super(r); }
        @Override public OutcomeReport reportOutcome(String rowId, Outcome outcome, StatusClass statusClass) {
            reported.add(rowId + ":" + outcome.name());
            return null;
        }
    }

    @Test
    void anAsyncHandlerIsNeverReportedAutomatically() throws Throwable {
        MockHttpServletRequest req = post("{}");
        req.setAsyncSupported(true);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        // The handler starts async processing and returns with the default 200.
        jakarta.servlet.FilterChain startsAsync = (rq, rs) -> rq.startAsync();
        Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
        new AgentAdmitFilter(config(), client, r -> "write:payments",
            AgentAdmitFilter.Options.withOutcomeReporting())
            .doFilter(req, resp, startsAsync);
        assertEquals(List.of(), client.reported, "nothing is reported while the handler is still running");
        org.springframework.mock.web.MockAsyncContext async =
            (org.springframework.mock.web.MockAsyncContext) req.getAsyncContext();
        assertTrue(async.getListeners().isEmpty(), "the filter leaves no listener behind");
        // The write aborts after the 200 was committed: the container signals
        // the error, then completes the cycle with the status unchanged.
        for (jakarta.servlet.AsyncListener l : async.getListeners()) {
            l.onError(new jakarta.servlet.AsyncEvent(async, new java.io.IOException("client went away")));
        }
        async.complete();
        assertEquals(200, resp.getStatus());
        assertEquals(List.of(), client.reported, "an aborted async response is never reported as executed");
        // A clean completion is not reported either: the app reports it.
        MockHttpServletRequest clean = post("{}");
        clean.setAsyncSupported(true);
        Reporting cleanClient = new Reporting(stub(200, activeWithRow("row_B")));
        new AgentAdmitFilter(config(), cleanClient, r -> "write:payments",
            AgentAdmitFilter.Options.withOutcomeReporting())
            .doFilter(clean, new MockHttpServletResponse(), startsAsync);
        clean.getAsyncContext().complete();
        assertEquals(List.of(), cleanClient.reported);
        assertEquals("row_B", clean.getAttribute("agentadmit.auditRowId"), "the row is there for the app's own report");
        // A handler that did not start async is reported at once, as before.
        Reporting sync = new Reporting(stub(200, activeWithRow("row_C")));
        new AgentAdmitFilter(config(), sync, r -> "write:payments",
            AgentAdmitFilter.Options.withOutcomeReporting())
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(List.of("row_C:" + IntrospectionClient.Outcome.EXECUTED.name()), sync.reported);
    }

    @org.springframework.web.bind.annotation.RestController
    static class AsyncPaymentsController {
        @org.springframework.web.bind.annotation.PostMapping("/api/payments")
        public java.util.concurrent.Callable<String> pay() { return () -> "paid"; }

        @org.springframework.web.bind.annotation.PostMapping("/api/deferred")
        public org.springframework.web.context.request.async.DeferredResult<String> deferred() {
            org.springframework.web.context.request.async.DeferredResult<String> result =
                new org.springframework.web.context.request.async.DeferredResult<>();
            result.setResult("deferred");
            return result;
        }
    }

    /** A filter mapped to REQUEST and ASYNC, through Spring MVC's own async redispatch. */
    @Test
    void theAsyncDispatchOfAnAcceptedCallIsNotVerifiedOrReportedAgain() throws Exception {
        for (String path : List.of("/api/payments", "/api/deferred")) {
            Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
            AgentAdmitFilter filter = new AgentAdmitFilter(config(), client, r -> "write:payments",
                AgentAdmitFilter.Options.withActionSummaryAndOutcomeReporting((r, b) -> "Pay")
                    .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD")));
            org.springframework.test.web.servlet.MockMvc mvc =
                org.springframework.test.web.servlet.setup.MockMvcBuilders
                    .standaloneSetup(new AsyncPaymentsController()).addFilters(filter).build();
            org.springframework.test.web.servlet.MvcResult started = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
                    .header("Authorization", "Bearer ag_at_dummy_token")
                    .contentType("application/json").content("{\"amount_text\":\"50.00\"}")).andReturn();
            assertTrue(started.getRequest().isAsyncStarted(), path + ": the handler went asynchronous");
            assertEquals(1, client.bodies.size());
            assertEquals("50.00", client.bodies.get(0).get("action_amount"));
            started.getAsyncResult(5000);
            org.springframework.test.web.servlet.MvcResult done = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch(started)).andReturn();
            assertEquals(jakarta.servlet.DispatcherType.ASYNC, done.getRequest().getDispatcherType());
            assertEquals(200, done.getResponse().getStatus(), path);
            assertEquals(path.equals("/api/payments") ? "paid" : "deferred", done.getResponse().getContentAsString());
            assertEquals(1, client.bodies.size(), path + ": the result's dispatch is not verified a second time");
            assertEquals(List.of(), client.reported, path + ": an asynchronous handler is not reported automatically");
        }
    }

    /**
     * Puts the request where Spring MVC has it when it dispatches the result
     * of an asynchronous handler: ASYNC dispatcher type, and a
     * WebAsyncManager on the request that holds a concurrent result.
     */
    private static MockHttpServletRequest resultDispatch(MockHttpServletRequest req) {
        req.setAsyncSupported(true);
        org.springframework.web.context.request.async.WebAsyncManager manager =
            org.springframework.web.context.request.async.WebAsyncUtils.getAsyncManager(req);
        manager.setAsyncWebRequest(new org.springframework.web.context.request.async.StandardServletAsyncWebRequest(
            req, new MockHttpServletResponse()));
        org.springframework.web.context.request.async.DeferredResult<String> result =
            new org.springframework.web.context.request.async.DeferredResult<>();
        try {
            manager.startDeferredResultProcessing(result);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        result.setResult("done");
        assertTrue(manager.hasConcurrentResult());
        req.setDispatcherType(jakarta.servlet.DispatcherType.ASYNC);
        return req;
    }

    @Test
    void onlyTheResultDispatchOfTheSameCallSkipsVerify() throws Exception {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options.withOutcomeReporting();
        RequiredScopeResolver byPath = r -> r.getRequestURI().startsWith("/api/records") ? "delete:records" : "write:payments";

        // The same call, its result being rendered: passed on, no verify, no
        // report, attributes kept.
        Reporting same = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter filter = new AgentAdmitFilter(config(), same, byPath, options);
        MockHttpServletRequest req = post("{}");
        req.setQueryString("step=1");
        filter.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
        same.reported.clear();
        MockFilterChain passed = new MockFilterChain();
        filter.doFilter(resultDispatch(req), new MockHttpServletResponse(), passed);
        assertSame(req, passed.getRequest(), "passed on as it is");
        assertEquals(1, same.bodies.size());
        assertEquals(List.of(), same.reported);
        assertEquals("row_A", req.getAttribute("agentadmit.auditRowId"));

        // The app's own AsyncContext.dispatch to the same URI: no Spring MVC
        // result is pending, the handler runs again, so the call is verified.
        Reporting own = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter ownFilter = new AgentAdmitFilter(config(), own, byPath, options);
        MockHttpServletRequest redispatched = post("{}");
        ownFilter.doFilter(redispatched, new MockHttpServletResponse(), new MockFilterChain());
        redispatched.setDispatcherType(jakarta.servlet.DispatcherType.ASYNC);
        ownFilter.doFilter(redispatched, new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, own.bodies.size(), "an ASYNC dispatch without a pending MVC result is a new call");

        // The same path with another query string is verified, pending result or not.
        Reporting query = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter queryFilter = new AgentAdmitFilter(config(), query, byPath, options);
        MockHttpServletRequest requeried = post("{}");
        requeried.setQueryString("payee=alex");
        queryFilter.doFilter(requeried, new MockHttpServletResponse(), new MockFilterChain());
        requeried.setQueryString("payee=sam");
        queryFilter.doFilter(resultDispatch(requeried), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, query.bodies.size());

        // A FORWARD of the same call is verified.
        Reporting forward = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter forwardFilter = new AgentAdmitFilter(config(), forward, byPath, options);
        MockHttpServletRequest forwarded = post("{}");
        forwardFilter.doFilter(forwarded, new MockHttpServletResponse(), new MockFilterChain());
        resultDispatch(forwarded).setDispatcherType(jakarta.servlet.DispatcherType.FORWARD);
        forwardFilter.doFilter(forwarded, new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, forward.bodies.size());

        // A result dispatch to another route is verified under that route's scope.
        Reporting other = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter otherFilter = new AgentAdmitFilter(config(), other, byPath, options);
        MockHttpServletRequest moved = post("{}");
        otherFilter.doFilter(moved, new MockHttpServletResponse(), new MockFilterChain());
        moved.setRequestURI("/api/records/delete");
        otherFilter.doFilter(resultDispatch(moved), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, other.bodies.size());
        assertEquals("delete:records", other.bodies.get(1).get("scope_used"));

        // The same path under another method or token is verified.
        Reporting method = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter methodFilter = new AgentAdmitFilter(config(), method, byPath, options);
        MockHttpServletRequest put = post("{}");
        methodFilter.doFilter(put, new MockHttpServletResponse(), new MockFilterChain());
        put.setMethod("PUT");
        methodFilter.doFilter(resultDispatch(put), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, method.bodies.size());

        Reporting token = new Reporting(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter tokenFilter = new AgentAdmitFilter(config(), token, byPath, options);
        MockHttpServletRequest retokened = post("{}");
        tokenFilter.doFilter(retokened, new MockHttpServletResponse(), new MockFilterChain());
        retokened.removeHeader("Authorization");
        retokened.addHeader("Authorization", "Bearer ag_at_another_token");
        tokenFilter.doFilter(resultDispatch(retokened), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, token.bodies.size());

        // A -> B -> A: filter A accepts, a forward through filter B verifies
        // the same request (the shared agentadmit.* attributes are B's now),
        // and a result dispatch back through A is verified again: A's
        // acceptance did not outlive B's verification.
        Reporting first = new Reporting(stub(200, activeWithRow("row_A")));
        Reporting second = new Reporting(stub(200, activeWithRow("row_B")));
        AgentAdmitFilter filterA = new AgentAdmitFilter(config(), first, byPath, options);
        AgentAdmitFilter filterB = new AgentAdmitFilter(config(), second, byPath, options);
        MockHttpServletRequest shared = post("{}");
        filterA.doFilter(shared, new MockHttpServletResponse(), new MockFilterChain());
        shared.setDispatcherType(jakarta.servlet.DispatcherType.FORWARD);
        filterB.doFilter(shared, new MockHttpServletResponse(), new MockFilterChain());
        assertEquals("row_B", shared.getAttribute("agentadmit.auditRowId"));
        filterA.doFilter(resultDispatch(shared), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, first.bodies.size(), "A verifies again: the request's attributes were B's");
        assertEquals("row_A", shared.getAttribute("agentadmit.auditRowId"), "and they are A's own again");
        // B's acceptance does not count for A either, while it is the last one.
        MockHttpServletRequest bLast = post("{}");
        filterB.doFilter(bLast, new MockHttpServletResponse(), new MockFilterChain());
        int beforeA = first.bodies.size();
        filterA.doFilter(resultDispatch(bLast), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(beforeA + 1, first.bodies.size());

        // A refused call leaves nothing behind: its result dispatch is verified.
        Reporting refusing = new Reporting(stub(401, "{\"active\":false,\"error\":\"invalid_token\"}"));
        AgentAdmitFilter refusingFilter = new AgentAdmitFilter(config(), refusing, byPath, options);
        MockHttpServletRequest refusedReq = post("{}");
        refusingFilter.doFilter(refusedReq, new MockHttpServletResponse(), new MockFilterChain());
        int afterFirst = refusing.bodies.size();
        assertTrue(afterFirst >= 1);
        MockFilterChain notPassed = new MockFilterChain();
        refusingFilter.doFilter(resultDispatch(refusedReq), new MockHttpServletResponse(), notPassed);
        assertTrue(refusing.bodies.size() > afterFirst, "verified again");
        assertNull(notPassed.getRequest(), "and refused again");

        // An accepted call whose later FORWARD pass is refused holds no
        // acceptance any more: the ASYNC dispatch after it is verified.
        class Switching extends Reporting {
            HttpResponse<String> now;
            Switching(HttpResponse<String> r) { super(r); now = r; }
            @Override HttpResponse<String> sendIntrospectionRequest(String t, VerifyTelemetry v) {
                super.sendIntrospectionRequest(t, v);
                return now;
            }
        }
        Switching switching = new Switching(stub(200, activeWithRow("row_A")));
        AgentAdmitFilter switchingFilter = new AgentAdmitFilter(config(), switching, byPath, options);
        MockHttpServletRequest twice = post("{}");
        switchingFilter.doFilter(twice, new MockHttpServletResponse(), new MockFilterChain());
        switching.now = stub(401, "{\"active\":false,\"error\":\"invalid_token\"}");
        twice.setDispatcherType(jakarta.servlet.DispatcherType.FORWARD);
        switchingFilter.doFilter(twice, new MockHttpServletResponse(), new MockFilterChain());
        int beforeAsync = switching.bodies.size();
        MockFilterChain afterRefusal = new MockFilterChain();
        switchingFilter.doFilter(resultDispatch(twice), new MockHttpServletResponse(), afterRefusal);
        assertTrue(switching.bodies.size() > beforeAsync, "verified again after the refused pass");
        assertNull(afterRefusal.getRequest());
    }

    /** Tells operations apart by reading the request body. */
    private static final RequiredScopeResolver BODY_READING_RESOLVER = r -> {
        try {
            return new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8).contains("\"pay\"")
                ? "write:payments" : "read:things";
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    };

    /**
     * A body-reading resolver, a filter without forScopes registered for
     * ASYNC too, and an asynchronous handler: the result dispatch arrives on
     * the original request, whose one-shot body is spent. It is recognised
     * without the resolver and rendered; nothing is verified twice.
     */
    @Test
    void aBodyReadingResolverAndAnAsyncHandlerWorkTogether() throws Exception {
        for (String path : List.of("/api/payments", "/api/deferred")) {
            Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
            AgentAdmitFilter filter = new AgentAdmitFilter(config(), client, BODY_READING_RESOLVER,
                AgentAdmitFilter.Options.withActionSummaryAndOutcomeReporting((r, b) -> "Pay")
                    .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD")));
            org.springframework.test.web.servlet.MockMvc mvc =
                org.springframework.test.web.servlet.setup.MockMvcBuilders
                    .standaloneSetup(new AsyncPaymentsController()).addFilters(filter).build();
            org.springframework.test.web.servlet.MvcResult started = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
                    .header("Authorization", "Bearer ag_at_dummy_token")
                    .contentType("application/json").content("{\"op\":\"pay\"}")).andReturn();
            assertEquals(1, client.bodies.size());
            assertEquals("write:payments", client.bodies.get(0).get("scope_used"), "the scope read from the body");
            assertEquals(-1, started.getRequest().getInputStream().read(), "the original body is spent");
            started.getAsyncResult(5000);
            org.springframework.test.web.servlet.MvcResult done = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch(started)).andReturn();
            assertEquals(200, done.getResponse().getStatus(), path);
            assertEquals(path.equals("/api/payments") ? "paid" : "deferred", done.getResponse().getContentAsString());
            assertEquals(1, client.bodies.size(), path + ": one verify");
            assertEquals(List.of(), client.reported);
        }
    }

    /**
     * A fast result asks for its dispatch before the chain unwinds, on a
     * container that stops reporting isAsyncStarted() from then on: the
     * default 200 of the first pass is not reported as executed.
     */
    @Test
    void aResultAlreadyWaitingForItsDispatchIsNotReported() throws Exception {
        Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
        MockHttpServletRequest req = post("{}");
        jakarta.servlet.FilterChain fastResult = (rq, rs) -> {
            // The mock itself: what the filter passes on wraps it.
            MockHttpServletRequest mock = req;
            resultDispatch(mock);
            mock.setDispatcherType(jakarta.servlet.DispatcherType.REQUEST);
            mock.setAsyncStarted(false);
        };
        new AgentAdmitFilter(config(), client, r -> "write:payments", AgentAdmitFilter.Options.withOutcomeReporting())
            .doFilter(req, new MockHttpServletResponse(), fastResult);
        assertFalse(req.isAsyncStarted());
        assertEquals(List.of(), client.reported, "a result waiting for its dispatch has no final status");
    }

    /** Without forScopes, a resolver that reads the body gets the cached copy, as before 2.1.0. */
    @Test
    void aResolverThatReadsTheBodyKeepsWorkingWithoutForScopes() throws Exception {
        String payload = "{\"op\":\"pay\",\"amount_text\":\"50.00\"}";
        RequiredScopeResolver readsBody = r -> {
            try {
                return new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8).contains("\"pay\"")
                    ? "write:payments" : "read:things";
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        for (boolean declaredLength : new boolean[] {true, false}) {
            MockHttpServletRequest req;
            if (declaredLength) {
                req = post(payload);
            } else {
                java.io.ByteArrayInputStream src = new java.io.ByteArrayInputStream(payload.getBytes(StandardCharsets.UTF_8));
                req = new MockHttpServletRequest("POST", "/api/payments") {
                    @Override public long getContentLengthLong() { return -1; }
                    @Override public int getContentLength() { return -1; }
                    @Override public jakarta.servlet.ServletInputStream getInputStream() {
                        return new jakarta.servlet.ServletInputStream() {
                            @Override public boolean isFinished() { return src.available() == 0; }
                            @Override public boolean isReady() { return true; }
                            @Override public void setReadListener(jakarta.servlet.ReadListener l) { }
                            @Override public int read() { return src.read(); }
                        };
                    }
                };
                req.addHeader("Authorization", "Bearer ag_at_dummy_token");
            }
            Capturing client = new Capturing(stub(200, ACTIVE_BODY));
            String[] summarized = {null};
            MockHttpServletResponse resp = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            new AgentAdmitFilter(config(), client, readsBody,
                AgentAdmitFilter.Options.withActionSummary((r, b) -> {
                    summarized[0] = new String(b, StandardCharsets.UTF_8);
                    return "Pay";
                })).doFilter(req, resp, chain);
            String mode = declaredLength ? "declared length" : "unknown length";
            assertEquals(200, resp.getStatus(), mode);
            assertEquals(1, client.bodies.size(), mode);
            assertEquals("write:payments", client.bodies.get(0).get("scope_used"), mode + ": the scope read from the body");
            assertEquals(VerifyTelemetry.requestDigestFor(payload.getBytes(StandardCharsets.UTF_8)),
                client.bodies.get(0).get("request_digest"), mode + ": the digest of the whole body");
            assertEquals(payload, summarized[0], mode + ": the summary sees the whole body");
            assertNotNull(chain.getRequest(), mode);
            assertEquals(payload, new String(chain.getRequest().getInputStream().readAllBytes(), StandardCharsets.UTF_8),
                mode + ": the controller reads the whole body");
            assertEquals("write:payments",
                ((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE));
        }
    }

    @Test
    void callbacksReadTheRouteScopeTheFilterResolved() throws Exception {
        AgentAdmitFilter.Options options = AgentAdmitFilter.Options
            .withActionSummary((r, b) ->
                "delete:records".equals(r.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))
                    ? "Delete 3 records" : "Pay invoice 1042")
            .withActionMoney((r, b) ->
                "write:payments".equals(r.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE))
                    ? ActionMoney.of("50.00", "USD") : null)
            .forScopes(java.util.Set.of("write:payments", "delete:records"));
        Capturing pay = new Capturing(stub(200, ACTIVE_BODY));
        new AgentAdmitFilter(config(), pay, r -> "write:payments", options)
            .doFilter(post("{}"), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals("50.00", pay.bodies.get(0).get("action_amount"));
        assertEquals("Pay invoice 1042", pay.bodies.get(0).get("action_summary"));
        // The other protected route keeps its digest and its own summary, and sends no money.
        Capturing del = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletRequest req = post("{}");
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), del, r -> "delete:records", options)
            .doFilter(req, new MockHttpServletResponse(), chain);
        assertEquals("Delete 3 records", del.bodies.get(0).get("action_summary"));
        assertNotNull(del.bodies.get(0).get("request_digest"));
        assertFalse(del.bodies.get(0).containsKey("action_amount"));
        assertEquals("delete:records", req.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE));
        // A later pass whose lookup finds nothing removes the attribute.
        new AgentAdmitFilter(config(), new Capturing(stub(200, ACTIVE_BODY)), r -> null, options)
            .doFilter((jakarta.servlet.http.HttpServletRequest) chain.getRequest(),
                new MockHttpServletResponse(), new MockFilterChain());
        assertNull(req.getAttribute(AgentAdmitFilter.ROUTE_SCOPE_ATTRIBUTE));
    }

    // ---- Second read 11 ----

    private static final java.util.concurrent.atomic.AtomicInteger CREATED_INVOKED =
        new java.util.concurrent.atomic.AtomicInteger();

    @org.springframework.web.bind.annotation.RestController
    static class CreatedController {
        @org.springframework.web.bind.annotation.PostMapping("/api/payments")
        @RequireScope("write:payments")
        @org.springframework.web.bind.annotation.ResponseStatus(org.springframework.http.HttpStatus.CREATED)
        public String pay() { CREATED_INVOKED.incrementAndGet(); return "paid"; }

        @org.springframework.web.bind.annotation.PostMapping("/api/payments/quiet")
        @RequireScope("write:payments")
        @org.springframework.web.bind.annotation.ResponseStatus(org.springframework.http.HttpStatus.NO_CONTENT)
        public void payQuietly() { CREATED_INVOKED.incrementAndGet(); }

        @org.springframework.web.bind.annotation.PostMapping("/api/payments/reason")
        @RequireScope("write:payments")
        @org.springframework.web.bind.annotation.ResponseStatus(
            code = org.springframework.http.HttpStatus.CREATED, reason = "made")
        public void payWithReason() { CREATED_INVOKED.incrementAndGet(); }

        @org.springframework.web.bind.annotation.PostMapping("/api/payments/present")
        @RequirePresence
        @org.springframework.web.bind.annotation.ResponseStatus(org.springframework.http.HttpStatus.CREATED)
        public String payPresent() { CREATED_INVOKED.incrementAndGet(); return "paid"; }
    }

    /** The controller behind the real scope aspect, as Spring AOP proxies it in an app. */
    private static Object behindTheAspect(Object controller) {
        org.springframework.aop.aspectj.annotation.AspectJProxyFactory factory =
            new org.springframework.aop.aspectj.annotation.AspectJProxyFactory(controller);
        factory.setProxyTargetClass(true);
        factory.addAspect(new ScopeEnforcementAspect());
        return factory.getProxy();
    }

    private static org.springframework.mock.web.MockHttpServletResponse performThroughMvc(
            AgentAdmitFilter filter, String path, boolean withToken) throws Exception {
        org.springframework.test.web.servlet.MockMvc mvc =
            org.springframework.test.web.servlet.setup.MockMvcBuilders
                .standaloneSetup(behindTheAspect(new CreatedController())).addFilters(filter).build();
        org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder call =
            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
                .contentType("application/json").content("{}");
        if (withToken) call = call.header("Authorization", "Bearer ag_at_dummy_token");
        return mvc.perform(call).andReturn().getResponse();
    }

    /**
     * Through Spring MVC's own dispatch: a refusal by the scope aspect on a
     * handler that carries @ResponseStatus keeps its status (MVC applies the
     * handler's success status after the method returns), the handler does
     * not run, and the outcome is reported by that status.
     */
    @Test
    void aRefusalByTheAspectKeepsItsStatusOnAHandlerWithAResponseStatus() throws Exception {
        AgentAdmitFilter.Options scoped = AgentAdmitFilter.Options.withOutcomeReporting()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        String failed = "row_A:" + IntrospectionClient.Outcome.FAILED.name();
        String unknown = "row_A:" + IntrospectionClient.Outcome.UNKNOWN.name();

        // 2.1.0's own refusal: the lookup before dispatch found nothing.
        for (String path : List.of("/api/payments", "/api/payments/quiet")) {
            CREATED_INVOKED.set(0);
            Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
            MockHttpServletResponse resp = performThroughMvc(
                new AgentAdmitFilter(config(), client, r -> null, scoped), path, true);
            assertEquals(500, resp.getStatus(), path);
            assertTrue(resp.isCommitted(), path);
            assertEquals("server_error", json(resp).get("error"), path);
            assertEquals(0, CREATED_INVOKED.get(), path + ": the handler does not run");
            assertEquals(List.of(unknown), client.reported, path);
        }

        // The older refusals end the same way. A token without the scope: 403.
        CREATED_INVOKED.set(0);
        String otherScope = "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"read:things\"],\"audit_row_id\":\"row_A\"}";
        Reporting client = new Reporting(stub(200, otherScope));
        MockHttpServletResponse resp = performThroughMvc(
            new AgentAdmitFilter(config(), client, r -> "write:payments",
                AgentAdmitFilter.Options.withOutcomeReporting()), "/api/payments", true);
        assertEquals(403, resp.getStatus());
        assertEquals("insufficient_scope", json(resp).get("error"));
        assertEquals("write:payments", json(resp).get("required_scope"));
        assertEquals(List.of("read:things"), json(resp).get("granted_scopes"), "the body is JSON an agent can parse");
        assertEquals(List.of(failed), client.reported);

        // No presence on the connection: 403.
        client = new Reporting(stub(200, activeWithRow("row_A")));
        resp = performThroughMvc(
            new AgentAdmitFilter(config(), client, r -> "write:payments",
                AgentAdmitFilter.Options.withOutcomeReporting()), "/api/payments/present", true);
        assertEquals(403, resp.getStatus());
        assertEquals("presence_required", json(resp).get("error"));
        assertEquals(List.of(failed), client.reported);

        // No agent token at all: 401.
        resp = performThroughMvc(
            new AgentAdmitFilter(config(), new Reporting(stub(200, activeWithRow("row_A"))),
                r -> "write:payments", AgentAdmitFilter.Options.withOutcomeReporting()), "/api/payments", false);
        assertEquals(401, resp.getStatus());
        assertEquals("invalid_token", json(resp).get("error"));
        assertEquals(0, CREATED_INVOKED.get(), "no refused call ran the handler");

        // An accepted call runs the handler and keeps the handler's own status.
        client = new Reporting(stub(200, activeWithRow("row_A")));
        resp = performThroughMvc(
            new AgentAdmitFilter(config(), client, r -> "write:payments", scoped), "/api/payments", true);
        assertEquals(201, resp.getStatus());
        assertEquals("paid", resp.getContentAsString());
        assertEquals(1, CREATED_INVOKED.get());
        assertEquals(List.of("row_A:" + IntrospectionClient.Outcome.EXECUTED.name()), client.reported);
    }

    /**
     * A plain servlet that starts async and requests its own dispatch before
     * the chain returns, on a container that from then on reports
     * isAsyncStarted() false and with no Spring MVC result pending: the
     * provisional 200 is not reported as executed.
     */
    @Test
    void aServletThatStartsAsyncAndDispatchesAtOnceIsNotReported() throws Exception {
        for (boolean withArguments : List.of(false, true)) {
            for (AgentAdmitFilter.Options options : List.of(
                    AgentAdmitFilter.Options.withOutcomeReporting(),
                    AgentAdmitFilter.Options.withActionSummaryAndOutcomeReporting((r, b) -> "Pay"))) {
                Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
                MockHttpServletRequest req = post("{}");
                req.setAsyncSupported(true);
                MockHttpServletResponse resp = new MockHttpServletResponse();
                jakarta.servlet.FilterChain dispatchesAtOnce = (rq, rs) -> {
                    jakarta.servlet.AsyncContext context = withArguments ? rq.startAsync(rq, rs) : rq.startAsync();
                    context.dispatch();
                    // The container took the dispatch: the request no longer reads as async-started.
                    req.setAsyncStarted(false);
                };
                new AgentAdmitFilter(config(), client, r -> "write:payments", options)
                    .doFilter(req, resp, dispatchesAtOnce);
                assertFalse(req.isAsyncStarted());
                assertEquals(200, resp.getStatus());
                assertEquals(List.of(), client.reported,
                    "started async during the pass: no final status, nothing reported (two arguments: " + withArguments + ")");
                assertEquals("row_A", req.getAttribute("agentadmit.auditRowId"), "the row is there for the app's own report");
            }
        }

        // A startAsync that fails started nothing: reported as before.
        Reporting refusedStart = new Reporting(stub(200, activeWithRow("row_A")));
        jakarta.servlet.FilterChain cannotStart = (rq, rs) ->
            assertThrows(IllegalStateException.class, rq::startAsync);
        new AgentAdmitFilter(config(), refusedStart, r -> "write:payments",
            AgentAdmitFilter.Options.withOutcomeReporting())
            .doFilter(post("{}"), new MockHttpServletResponse(), cannotStart);
        assertEquals(List.of("row_A:" + IntrospectionClient.Outcome.EXECUTED.name()), refusedStart.reported);

        // Without outcome reporting or a body option the request is passed on as it came.
        MockHttpServletRequest plain = post("{}");
        MockFilterChain plainChain = new MockFilterChain();
        new AgentAdmitFilter(config(), new Reporting(stub(200, activeWithRow("row_A"))), r -> "write:payments",
            AgentAdmitFilter.Options.defaults()).doFilter(plain, new MockHttpServletResponse(), plainChain);
        assertSame(plain, plainChain.getRequest());
    }

    private static final List<String> VERIFICATION_NAMES = List.of(
        "agentadmit.authType", "agentadmit.userId", "agentadmit.scopes", "agentadmit.connectionId",
        "agentadmit.actionConfirmation", "agentadmit.auditRowId",
        AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE, AgentAdmitFilter.ACTION_BODY_SCOPES_ATTRIBUTE,
        AgentAdmitFilter.ACTION_MONEY_SENT_ATTRIBUTE, AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE);

    private static final String CONSUMED_WITH_ROW =
        "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"write:payments\"],\"audit_row_id\":\"row_A\","
            + "\"action_confirmation\":{\"action_session_id\":\"asess_abc\",\"consumed\":true}}";

    /** A first, accepted pass with money, a confirmation and an audit row; returns what it passed on. */
    private static jakarta.servlet.http.HttpServletRequest acceptedFirstPass() throws Exception {
        AgentAdmitFilter.Options first = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        MockFilterChain chain = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, CONSUMED_WITH_ROW)), r -> "write:payments", first)
            .doFilter(post("{}"), new MockHttpServletResponse(), chain);
        jakarta.servlet.http.HttpServletRequest passed = (jakarta.servlet.http.HttpServletRequest) chain.getRequest();
        for (String name : VERIFICATION_NAMES) {
            assertNotNull(passed.getAttribute(name), name + " is set by the first pass");
        }
        return passed;
    }

    /**
     * A second verifying pass over the same request (a forward) starts with
     * nothing of the first: its resolver and callbacks read no earlier
     * confirmation, audit row, agent or scope, and a pass that is refused
     * early leaves none of them behind.
     */
    @Test
    void aVerifyingPassStartsWithNothingOfAnEarlierOne() throws Exception {
        // What the second pass's own resolver and callbacks can read.
        List<String> seen = new ArrayList<>();
        java.util.function.BiConsumer<String, jakarta.servlet.http.HttpServletRequest> look = (who, r) -> {
            for (String name : VERIFICATION_NAMES) {
                if (r.getAttribute(name) != null) seen.add(who + ":" + name);
            }
            if (r.getAttribute(AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE) != null) seen.add(who + ":moneyError");
        };
        List<String> ran = new ArrayList<>();
        AgentAdmitFilter.Options second = AgentAdmitFilter.Options
            .withActionSummary((r, b) -> { ran.add("summary"); look.accept("summary", r); return "Pay"; })
            .withActionMoney((r, b) -> { ran.add("money"); look.accept("money", r); return null; });
        RequiredScopeResolver looking = r -> { ran.add("resolver"); look.accept("resolver", r); return "write:payments"; };
        MockFilterChain passedOn = new MockFilterChain();
        new AgentAdmitFilter(config(), new Capturing(stub(200, ACTIVE_BODY)), looking, second)
            .doFilter(acceptedFirstPass(), new MockHttpServletResponse(), passedOn);
        assertNotNull(passedOn.getRequest());
        assertEquals(java.util.Set.of("resolver", "summary", "money"), new java.util.HashSet<>(ran));
        assertEquals(List.of(), seen, "the second pass reads nothing of the first");

        // Refused passes: by the hosted service (an unknown token, a staged
        // confirmation), by the money provider, by an unreadable body.
        String staged = "{\"active\":true,\"error\":\"confirmation_required\",\"confirmation\":{"
            + CONFIRMATION_BASE + "}}";
        AgentAdmitFilter.Options money = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"));
        AgentAdmitFilter.Options throwing = AgentAdmitFilter.Options.defaults()
            .withActionMoney((r, b) -> { throw new IllegalStateException("boom"); });
        Map<String, AgentAdmitFilter> refusing = new java.util.LinkedHashMap<>();
        refusing.put("unknown token", new AgentAdmitFilter(config(),
            new Capturing(stub(401, "{\"active\":false,\"error\":\"invalid_token\"}")), r -> "write:payments", money));
        refusing.put("staged confirmation", new AgentAdmitFilter(config(),
            new Capturing(stub(200, staged)), r -> "write:payments", money));
        refusing.put("money provider", new AgentAdmitFilter(config(),
            new Capturing(stub(200, ACTIVE_BODY)), r -> "write:payments", throwing));
        for (Map.Entry<String, AgentAdmitFilter> entry : refusing.entrySet()) {
            jakarta.servlet.http.HttpServletRequest forwarded = acceptedFirstPass();
            MockFilterChain refused = new MockFilterChain();
            MockHttpServletResponse resp = new MockHttpServletResponse();
            entry.getValue().doFilter(forwarded, resp, refused);
            assertNull(refused.getRequest(), entry.getKey() + ": the chain does not continue");
            assertTrue(resp.getStatus() >= 400, entry.getKey());
            for (String name : VERIFICATION_NAMES) {
                assertNull(forwarded.getAttribute(name), entry.getKey() + ": " + name + " of the first pass is gone");
            }
        }

        // The result dispatch Spring MVC makes of an accepted call keeps them:
        // that pass verifies nothing, and the handler's result still belongs
        // to the verification the attributes describe.
        Reporting client = new Reporting(stub(200, CONSUMED_WITH_ROW));
        AgentAdmitFilter same = new AgentAdmitFilter(config(), client, r -> "write:payments", money);
        MockHttpServletRequest req = post("{}");
        same.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
        same.doFilter(resultDispatch(req), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(1, client.bodies.size());
        assertEquals("row_A", req.getAttribute("agentadmit.auditRowId"));
        assertNotNull(req.getAttribute("agentadmit.actionConfirmation"));
    }

    /**
     * A handler whose @ResponseStatus carries a reason: Spring calls
     * sendError on the committed refusal, which throws. The caller still has
     * the refusal, the handler did not run, nothing is reported as executed.
     */
    @Test
    void aRefusalOnAHandlerWhoseResponseStatusHasAReasonStillReachesTheCaller() throws Exception {
        CREATED_INVOKED.set(0);
        String otherScope = "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"read:things\"],\"audit_row_id\":\"row_A\"}";
        Reporting client = new Reporting(stub(200, otherScope));
        MockHttpServletResponse[] seen = new MockHttpServletResponse[1];
        jakarta.servlet.Filter capture = (rq, rs, chain) -> {
            seen[0] = (MockHttpServletResponse) rs;
            chain.doFilter(rq, rs);
        };
        org.springframework.test.web.servlet.MockMvc mvc =
            org.springframework.test.web.servlet.setup.MockMvcBuilders
                .standaloneSetup(behindTheAspect(new CreatedController()))
                .addFilters(capture, new AgentAdmitFilter(config(), client, r -> "write:payments",
                    AgentAdmitFilter.Options.withOutcomeReporting())).build();
        jakarta.servlet.ServletException thrown = assertThrows(jakarta.servlet.ServletException.class, () ->
            mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/payments/reason")
                .header("Authorization", "Bearer ag_at_dummy_token").contentType("application/json").content("{}")));
        assertInstanceOf(IllegalStateException.class, thrown.getCause());
        assertEquals(403, seen[0].getStatus());
        assertEquals("insufficient_scope", json(seen[0]).get("error"));
        assertEquals(0, CREATED_INVOKED.get());
        assertEquals(List.of(), client.reported, "never reported as executed");
    }

    // ---- Second read 12 ----

    private static final String ACCEPTED_WITH_CONSENT =
        "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"write:payments\"],\"audit_row_id\":\"row_A\","
            + "\"action_confirmation\":{\"action_session_id\":\"asess_abc\",\"consumed\":true},"
            + "\"consent\":{\"caller_class\":\"external_agent\",\"granted\":true,\"source\":\"setting\"}}";

    private static final String REPLAY_DENIAL = "{\"active\":false,\"error\":\"invalid_token\"}";

    /** Answers the verify calls in order; the last answer repeats. */
    private static class Sequence extends Reporting {
        private final java.util.ArrayDeque<HttpResponse<String>> answers = new java.util.ArrayDeque<>();
        @SafeVarargs
        Sequence(HttpResponse<String>... responses) {
            super(responses[0]);
            answers.addAll(List.of(responses));
        }
        @Override HttpResponse<String> sendIntrospectionRequest(String t, VerifyTelemetry v) {
            super.sendIntrospectionRequest(t, v);
            return answers.size() > 1 ? answers.poll() : answers.peek();
        }
    }

    private static CallerConsentFilter consentFilter(IntrospectionClient client) {
        return new CallerConsentFilter(config(), client, null,
            new CallerConsentFilter.Options(null, null, "write:payments", null, false));
    }

    /**
     * CallerConsentFilter mapped to REQUEST and ASYNC, through Spring MVC's
     * own async redispatch: the first verify spends the confirmation, a
     * second one would be a replay refusal. One verify, the result rendered,
     * the accepted call's attributes kept.
     */
    @Test
    void callerConsentFilterDoesNotVerifyTheResultDispatchOfItsOwnAcceptedCall() throws Exception {
        for (String path : List.of("/api/payments", "/api/deferred")) {
            Sequence client = new Sequence(stub(200, ACCEPTED_WITH_CONSENT), stub(401, REPLAY_DENIAL));
            org.springframework.test.web.servlet.MockMvc mvc =
                org.springframework.test.web.servlet.setup.MockMvcBuilders
                    .standaloneSetup(new AsyncPaymentsController()).addFilters(consentFilter(client)).build();
            org.springframework.test.web.servlet.MvcResult started = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
                    .header("Authorization", "Bearer ag_at_dummy_token")
                    .contentType("application/json").content("{}")).andReturn();
            assertTrue(started.getRequest().isAsyncStarted(), path + ": the handler went asynchronous");
            assertEquals(1, client.bodies.size());
            started.getAsyncResult(5000);
            org.springframework.test.web.servlet.MvcResult done = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch(started)).andReturn();
            assertEquals(jakarta.servlet.DispatcherType.ASYNC, done.getRequest().getDispatcherType());
            assertEquals(200, done.getResponse().getStatus(), path + ": the finished result is not replaced by a refusal");
            assertEquals(path.equals("/api/payments") ? "paid" : "deferred", done.getResponse().getContentAsString());
            assertEquals(1, client.bodies.size(), path + ": the result's dispatch is not verified a second time");
            assertEquals("row_A", done.getRequest().getAttribute("agentadmit.auditRowId"), path);
            assertNotNull(done.getRequest().getAttribute("agentadmit.actionConfirmation"), path);
            assertNotNull(done.getRequest().getAttribute("agentadmit.consent"), path);
        }
    }

    @Test
    void callerConsentFilterVerifiesEveryOtherAsyncDispatch() throws Exception {
        // The same call, its result being rendered: passed on, nothing verified.
        Sequence same = new Sequence(stub(200, ACCEPTED_WITH_CONSENT), stub(401, REPLAY_DENIAL));
        CallerConsentFilter filter = consentFilter(same);
        MockHttpServletRequest req = post("{}");
        filter.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
        MockFilterChain passed = new MockFilterChain();
        filter.doFilter(resultDispatch(req), new MockHttpServletResponse(), passed);
        assertSame(req, passed.getRequest());
        assertEquals(1, same.bodies.size());

        // The app's own AsyncContext.dispatch: no MVC result pending, verified (and refused here).
        Sequence own = new Sequence(stub(200, ACCEPTED_WITH_CONSENT), stub(401, REPLAY_DENIAL));
        CallerConsentFilter ownFilter = consentFilter(own);
        MockHttpServletRequest redispatched = post("{}");
        ownFilter.doFilter(redispatched, new MockHttpServletResponse(), new MockFilterChain());
        redispatched.setDispatcherType(jakarta.servlet.DispatcherType.ASYNC);
        MockFilterChain refused = new MockFilterChain();
        MockHttpServletResponse refusedResp = new MockHttpServletResponse();
        ownFilter.doFilter(redispatched, refusedResp, refused);
        assertEquals(2, own.bodies.size(), "an ASYNC dispatch without a pending MVC result is a new call");
        assertNull(refused.getRequest());
        assertEquals(401, refusedResp.getStatus());
        assertNull(redispatched.getAttribute("agentadmit.auditRowId"), "the refused pass leaves no accepted row");

        // Another query string, another path, another token: each verified.
        for (String change : List.of("query", "path", "token")) {
            Sequence client = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
            CallerConsentFilter f = consentFilter(client);
            MockHttpServletRequest call = post("{}");
            call.setQueryString("payee=alex");
            f.doFilter(call, new MockHttpServletResponse(), new MockFilterChain());
            if (change.equals("query")) call.setQueryString("payee=sam");
            if (change.equals("path")) call.setRequestURI("/api/records");
            if (change.equals("token")) {
                call.removeHeader("Authorization");
                call.addHeader("Authorization", "Bearer ag_at_other_token");
            }
            f.doFilter(resultDispatch(call), new MockHttpServletResponse(), new MockFilterChain());
            assertEquals(2, client.bodies.size(), change);
        }

        // A record one filter wrote never matches the other, in either direction.
        Sequence consentSide = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        Sequence filterSide = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        MockHttpServletRequest first = post("{}");
        new AgentAdmitFilter(config(), filterSide, r -> "write:payments", AgentAdmitFilter.Options.defaults())
            .doFilter(first, new MockHttpServletResponse(), new MockFilterChain());
        consentFilter(consentSide).doFilter(resultDispatch(first), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(1, consentSide.bodies.size(), "AgentAdmitFilter's acceptance is not CallerConsentFilter's");
        MockHttpServletRequest second = post("{}");
        Sequence consentFirst = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        Sequence filterSecond = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        consentFilter(consentFirst).doFilter(second, new MockHttpServletResponse(), new MockFilterChain());
        new AgentAdmitFilter(config(), filterSecond, r -> "write:payments", AgentAdmitFilter.Options.defaults())
            .doFilter(resultDispatch(second), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(1, filterSecond.bodies.size(), "CallerConsentFilter's acceptance is not AgentAdmitFilter's");
        // Two CallerConsentFilter instances do not share one either.
        MockHttpServletRequest third = post("{}");
        Sequence one = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        Sequence two = new Sequence(stub(200, ACCEPTED_WITH_CONSENT));
        consentFilter(one).doFilter(third, new MockHttpServletResponse(), new MockFilterChain());
        consentFilter(two).doFilter(resultDispatch(third), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(1, two.bodies.size());

        // Accepted by the hosted service but refused here (scope not granted):
        // no acceptance is recorded, so the result dispatch is verified.
        String noScope = ACCEPTED_WITH_CONSENT.replace("write:payments", "read:things");
        Sequence unscoped = new Sequence(stub(200, noScope));
        CallerConsentFilter unscopedFilter = consentFilter(unscoped);
        MockHttpServletRequest denied = post("{}");
        MockHttpServletResponse deniedResp = new MockHttpServletResponse();
        unscopedFilter.doFilter(denied, deniedResp, new MockFilterChain());
        assertEquals(403, deniedResp.getStatus());
        assertNull(denied.getAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE));
        unscopedFilter.doFilter(resultDispatch(denied), new MockHttpServletResponse(), new MockFilterChain());
        assertEquals(2, unscoped.bodies.size());
    }

    private static org.springframework.mock.web.MockHttpServletResponse performThroughFilters(
            String path, jakarta.servlet.Filter... filters) throws Exception {
        org.springframework.test.web.servlet.MockMvc mvc =
            org.springframework.test.web.servlet.setup.MockMvcBuilders
                .standaloneSetup(behindTheAspect(new CreatedController())).addFilters(filters).build();
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
            .header("Authorization", "Bearer ag_at_dummy_token")
            .contentType("application/json").content("{}")).andReturn().getResponse();
    }

    /** As Spring's ShallowEtagHeaderFilter and logging filters do: cache the body, copy it after the chain. */
    private static jakarta.servlet.Filter cachingFilter() {
        return (rq, rs, chain) -> {
            org.springframework.web.util.ContentCachingResponseWrapper wrapper =
                new org.springframework.web.util.ContentCachingResponseWrapper(
                    (jakarta.servlet.http.HttpServletResponse) rs);
            chain.doFilter(rq, wrapper);
            wrapper.copyBodyToResponse();
        };
    }

    /** A buffering response this SDK does not know: its flush commits nothing. */
    private static jakarta.servlet.Filter lazyFlushFilter() {
        return (rq, rs, chain) -> chain.doFilter(rq,
            new jakarta.servlet.http.HttpServletResponseWrapper((jakarta.servlet.http.HttpServletResponse) rs) {
                @Override public void flushBuffer() { }
            });
    }

    /**
     * A refusal by the scope aspect behind a response wrapper whose flush
     * commits nothing: the handler's @ResponseStatus must still not turn it
     * into a success.
     */
    @Test
    void aRefusalByTheAspectStaysARefusalBehindABufferingResponse() throws Exception {
        AgentAdmitFilter.Options scoped = AgentAdmitFilter.Options.withOutcomeReporting()
            .withActionMoney((r, b) -> ActionMoney.of("50.00", "USD"))
            .forScopes(java.util.Set.of("write:payments"));
        String failed = "row_A:" + IntrospectionClient.Outcome.FAILED.name();
        String unknown = "row_A:" + IntrospectionClient.Outcome.UNKNOWN.name();
        String otherScope = "{\"active\":true,\"user_id\":\"user_1\",\"connection_id\":\"conn_1\","
            + "\"scopes\":[\"read:things\"],\"audit_row_id\":\"row_A\"}";

        // Spring's ContentCachingResponseWrapper inside our filter, outside it, and twice.
        for (String where : List.of("inside", "outside", "twice")) {
            for (String path : List.of("/api/payments", "/api/payments/quiet")) {
                // The 500: the lookup before dispatch found nothing.
                CREATED_INVOKED.set(0);
                Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
                AgentAdmitFilter filter = new AgentAdmitFilter(config(), client, r -> null, scoped);
                MockHttpServletResponse resp = switch (where) {
                    case "inside" -> performThroughFilters(path, filter, cachingFilter());
                    case "outside" -> performThroughFilters(path, cachingFilter(), filter);
                    default -> performThroughFilters(path, cachingFilter(), filter, cachingFilter());
                };
                assertEquals(500, resp.getStatus(), where + " " + path);
                assertEquals("server_error", json(resp).get("error"), where + " " + path);
                assertEquals(0, CREATED_INVOKED.get(), where + " " + path + ": the handler does not run");
                assertEquals(List.of(unknown), client.reported, where + " " + path);

                // The 403: a token without the scope.
                client = new Reporting(stub(200, otherScope));
                filter = new AgentAdmitFilter(config(), client, r -> "write:payments",
                    AgentAdmitFilter.Options.withOutcomeReporting());
                resp = switch (where) {
                    case "inside" -> performThroughFilters(path, filter, cachingFilter());
                    case "outside" -> performThroughFilters(path, cachingFilter(), filter);
                    default -> performThroughFilters(path, cachingFilter(), filter, cachingFilter());
                };
                assertEquals(403, resp.getStatus(), where + " " + path);
                assertEquals("insufficient_scope", json(resp).get("error"), where + " " + path);
                assertEquals(List.of("read:things"), json(resp).get("granted_scopes"));
                assertEquals(0, CREATED_INVOKED.get(), where + " " + path);
                assertEquals(List.of(failed), client.reported, where + " " + path);
            }
            // An accepted call behind the same wrapper keeps the handler's own status and body.
            CREATED_INVOKED.set(0);
            Reporting accepted = new Reporting(stub(200, activeWithRow("row_A")));
            AgentAdmitFilter acceptingFilter = new AgentAdmitFilter(config(), accepted, r -> "write:payments", scoped);
            MockHttpServletResponse ok = switch (where) {
                case "inside" -> performThroughFilters("/api/payments", acceptingFilter, cachingFilter());
                case "outside" -> performThroughFilters("/api/payments", cachingFilter(), acceptingFilter);
                default -> performThroughFilters("/api/payments", cachingFilter(), acceptingFilter, cachingFilter());
            };
            assertEquals(201, ok.getStatus(), where);
            assertEquals("paid", ok.getContentAsString(), where);
            assertEquals(1, CREATED_INVOKED.get(), where);
            assertEquals(List.of("row_A:" + IntrospectionClient.Outcome.EXECUTED.name()), accepted.reported);
        }

        // A buffering response of another kind: the refusal cannot be
        // committed, so it ends MVC's success path as an exception. The
        // status is the refusal's, the handler does not run, nothing is
        // reported as executed.
        for (String path : List.of("/api/payments", "/api/payments/quiet")) {
            CREATED_INVOKED.set(0);
            Reporting client = new Reporting(stub(200, activeWithRow("row_A")));
            MockHttpServletResponse resp = performThroughFilters(path,
                new AgentAdmitFilter(config(), client, r -> null, scoped), lazyFlushFilter());
            assertEquals(500, resp.getStatus(), path);
            assertEquals(ScopeEnforcementAspect.UNCOMMITTED_REFUSAL_REASON, resp.getErrorMessage(), path);
            assertEquals("", resp.getContentAsString(), path + ": the half-written refusal body is taken back");
            assertEquals(0, CREATED_INVOKED.get(), path);
            assertEquals(List.of(unknown), client.reported, path);

            client = new Reporting(stub(200, otherScope));
            resp = performThroughFilters(path, lazyFlushFilter(),
                new AgentAdmitFilter(config(), client, r -> "write:payments",
                    AgentAdmitFilter.Options.withOutcomeReporting()));
            assertEquals(403, resp.getStatus(), path);
            assertEquals(0, CREATED_INVOKED.get(), path);
            assertEquals(List.of(failed), client.reported, path);
        }
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void sneak(Throwable t) throws E { throw (E) t; }

    /** A checked exception out of a callback that declares none (Kotlin, or a generic throw). */
    @Test
    void aCheckedExceptionFromACallbackIsHandledLikeAnyOther() throws Exception {
        java.io.IOException boom = new java.io.IOException("ledger file unreadable");
        Capturing client = new Capturing(stub(200, ACTIVE_BODY));
        MockHttpServletRequest req = post("{}");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter(client, AgentAdmitFilter.Options.defaults().withActionMoney((r, b) -> {
            ActionMoneyTest.<RuntimeException>sneak(boom);
            return null;
        })).doFilter(req, resp, chain);
        assertEquals(500, resp.getStatus());
        assertEquals("server_error", json(resp).get("error"));
        assertEquals(AgentAdmitException.ActionMoneyOptionError.MESSAGE, json(resp).get("error_description"));
        assertFalse(resp.getContentAsString().contains("ledger file"));
        assertEquals(0, client.bodies.size(), "no verify call");
        assertNull(chain.getRequest());
        assertSame(boom, ((AgentAdmitException.ActionMoneyOptionError)
            req.getAttribute(AgentAdmitFilter.ACTION_MONEY_ERROR_ATTRIBUTE)).getAppError());

        // The summary is a description: the call goes on without it, and
        // still declares its scope and body digest, so a confirm-each-time
        // scope still asks for its confirmation.
        Capturing summaryClient = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain summaryChain = new MockFilterChain();
        filter(summaryClient, AgentAdmitFilter.Options.withActionSummary((r, b) -> {
            ActionMoneyTest.<RuntimeException>sneak(boom);
            return null;
        })).doFilter(post("{}"), new MockHttpServletResponse(), summaryChain);
        assertNotNull(summaryChain.getRequest(), "the call goes on");
        assertEquals(1, summaryClient.bodies.size());
        assertFalse(summaryClient.bodies.get(0).containsKey("action_summary"));
        assertEquals("write:payments", summaryClient.bodies.get(0).get("scope_used"));
        assertNotNull(summaryClient.bodies.get(0).get("request_digest"));

        // Second read 13: a checked exception from the scope resolver is NOT
        // turned into "no scope" (a call verified without its scope asks for
        // no confirmation). It leaves the filter, as before 2.1.0: nothing is
        // verified and the chain does not continue.
        Capturing resolverClient = new Capturing(stub(200, ACTIVE_BODY));
        MockFilterChain resolverChain = new MockFilterChain();
        AgentAdmitFilter failingResolver = new AgentAdmitFilter(config(), resolverClient, r -> {
            ActionMoneyTest.<RuntimeException>sneak(boom);
            return null;
        }, AgentAdmitFilter.Options.withActionSummary((r, b) -> "Pay"));
        Throwable thrown = assertThrows(Throwable.class,
            () -> failingResolver.doFilter(post("{}"), new MockHttpServletResponse(), resolverChain));
        assertSame(boom, thrown);
        assertEquals(0, resolverClient.bodies.size(), "no verify call");
        assertNull(resolverChain.getRequest(), "the handler is not reached");
    }
}
