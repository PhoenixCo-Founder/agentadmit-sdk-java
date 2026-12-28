package readme;

import com.agentadmit.AgentAdmitConfig;
import com.agentadmit.CallerConsentFilter;
import com.agentadmit.ConsentClient;
import com.agentadmit.IntrospectionClient;
import com.agentadmit.RequireScopeIfAgent;
import com.sun.net.httpserver.HttpServer;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The README's Quick Start in a running Spring Boot app: the consent gate runs
 * in front of the auto-registered AgentAdmitFilter, so a call is verified once.
 * The two classes are copied from the README; change both together.
 */
@EnabledIfSystemProperty(named = "expect.aspectj", matches = "true")
class QuickStartTest {

    record Order(String owner) { }

    record OrderRequest(String item) { }

    static class OrderService {
        List<Order> forUser(String owner) {
            return List.of(new Order(owner));
        }

        Order create(String owner, OrderRequest order) {
            return new Order(owner);
        }
    }

    static final OrderService orderService = new OrderService();

    static String signedInUserId(HttpServletRequest req) {
        return null;
    }

    @Configuration
    @EnableAutoConfiguration
    @Import({OrdersConsentConfig.class, OrderController.class})
    static class App { }

    // Agents: the data owner's consent for external agents, then the scope.
    // People: passed through, so your own sign-in check decides.
    @Configuration
    public static class OrdersConsentConfig {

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

    @RestController
    @RequestMapping("/api/orders")
    public static class OrderController {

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

    @Test
    void anAgentsCallIsVerifiedOnceAndOnlyTheWriteIsReported() throws Exception {
        List<String> hosted = new CopyOnWriteArrayList<>();
        AtomicBoolean consent = new AtomicBoolean(true);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            boolean verify = path.endsWith("/verify");
            hosted.add(verify
                    ? "verify " + field(body, "scope_used") + (body.contains("\"consent_first\":true") ? " consent first" : "")
                    : path.replaceFirst(".*/audit/", "") + " " + field(body, "outcome"));
            byte[] answer = (verify
                    ? "{\"active\":true,\"user_id\":\"u1\",\"connection_id\":\"c1\",\"scopes\":[\"read:orders\",\"create:orders\"],"
                        + "\"consent\":{\"caller_class\":\"external_agent\",\"granted\":" + consent + ",\"source\":\"user\"},\"audit_row_id\":\"r1\"}"
                    : "{\"outcome_row_id\":\"o1\",\"outcome\":\"executed\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        String api = "http://127.0.0.1:" + server.getAddress().getPort();
        try (var ctx = SpringApplication.run(App.class, "--server.port=0", "--agentadmit.app-id=app_x",
                "--agentadmit.api-key=aa_test_x", "--agentadmit.api-url=" + api,
                "--agentadmit.verify-url=" + api + "/api/v1/verify")) {
            String app = "http://127.0.0.1:" + ctx.getEnvironment().getProperty("local.server.port") + "/api/orders";

            HttpResponse<String> read = send(HttpRequest.newBuilder(URI.create(app)).header("Authorization", "Bearer ag_at_x"));
            assertThat(read.statusCode()).isEqualTo(200);
            assertThat(read.body()).contains("u1");
            assertThat(hosted).containsExactly("verify read:orders consent first");

            hosted.clear();
            assertThat(send(HttpRequest.newBuilder(URI.create(app)).header("Authorization", "Bearer ag_at_x")
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"item\":\"x\"}")))
                    .statusCode()).isEqualTo(201);
            for (int i = 0; i < 50 && hosted.size() < 2; i++) {
                Thread.sleep(20); // the report may follow the response
            }
            assertThat(hosted).containsExactly("verify create:orders consent first", "r1/outcome executed");

            // Consent switched off, both scopes still granted: the gate itself refuses.
            consent.set(false);
            hosted.clear();
            HttpResponse<String> refused = send(HttpRequest.newBuilder(URI.create(app)).header("Authorization", "Bearer ag_at_x"));
            assertThat(refused.statusCode()).isEqualTo(403);
            assertThat(refused.body()).contains("consent_not_granted");
            refused = send(HttpRequest.newBuilder(URI.create(app)).header("Authorization", "Bearer ag_at_x")
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"item\":\"x\"}")));
            assertThat(refused.statusCode()).isEqualTo(403);
            assertThat(refused.body()).contains("consent_not_granted");
            assertThat(hosted).containsExactly("verify read:orders consent first", "verify create:orders consent first");

            hosted.clear();
            assertThat(send(HttpRequest.newBuilder(URI.create(app))).statusCode()).isEqualTo(401);
            assertThat(hosted).isEmpty();
        } finally {
            server.stop(0);
        }
    }

    private static String field(String json, String name) {
        return json.replaceAll(".*\"" + name + "\":\"([^\"]+)\".*", "$1");
    }

    private static HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
