package smoke;

import com.agentadmit.AgentAdmitConfig;
import com.agentadmit.AgentAdmitFilter;
import com.agentadmit.IntrospectionClient;
import com.agentadmit.ScopeEnforcementAspect;
import com.agentadmit.VerifyTelemetry;
import org.junit.jupiter.api.Test;
import org.springframework.aop.support.AopUtils;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.util.ClassUtils;
import org.springframework.web.context.WebApplicationContext;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Runs the SDK jar (built once on the compile line) inside a real Spring Boot
 * app of the Boot line under test. The test that applies is chosen by
 * -Dexpect.aspectj, and each test first asserts that AspectJ's presence
 * matches that expectation, so a wrong build cannot pass by skipping.
 */
class EnforcementSmokeTest {

    private static final boolean EXPECT_ASPECTJ = Boolean.parseBoolean(System.getProperty("expect.aspectj", "true"));
    private static final boolean HAS_ASPECTJ =
            ClassUtils.isPresent("org.aspectj.lang.annotation.Aspect", EnforcementSmokeTest.class.getClassLoader());

    /** Introspection stub: ag_at_reader holds read:orders only. No network. */
    @Configuration(proxyBeanMethods = false)
    static class StubIntrospection {
        @Bean
        IntrospectionClient introspectionClient(AgentAdmitConfig config) {
            return new IntrospectionClient(config) {
                @Override
                public IntrospectionResult verify(String token, VerifyTelemetry telemetry) {
                    return result(token);
                }

                @Override
                public IntrospectionResult verify(String token) {
                    return result(token);
                }

                private IntrospectionResult result(String token) {
                    if (!"ag_at_reader".equals(token)) {
                        return null;
                    }
                    return new IntrospectionResult("user_1", "conn_1", List.of("read:orders"), "smoke",
                            "user_1", "agent", "app_smoke", "jti_1", Long.MAX_VALUE,
                            Map.of(), null, null, null);
                }
            };
        }
    }

    private static ConfigurableApplicationContext start() {
        SpringApplication app = new SpringApplication(SmokeApp.class, StubIntrospection.class);
        app.setWebApplicationType(WebApplicationType.SERVLET);
        return app.run("--server.port=0", "--agentadmit.app-id=app_smoke", "--agentadmit.api-key=aa_test_smoke");
    }

    @Test
    void withAspectJScopesAreEnforced() throws Exception {
        assertThat(HAS_ASPECTJ).as("AspectJ on the classpath").isEqualTo(EXPECT_ASPECTJ);
        if (!EXPECT_ASPECTJ) {
            return;
        }
        try (ConfigurableApplicationContext ctx = start()) {
            assertThat(ctx.getBean(ScopeEnforcementAspect.class)).isNotNull();
            assertThat(AopUtils.isAopProxy(ctx.getBean(SmokeApp.OrdersController.class))).isTrue();
            AgentAdmitFilter filter = ctx.getBean(AgentAdmitFilter.class);
            MockMvc mvc = MockMvcBuilders.webAppContextSetup((WebApplicationContext) ctx).addFilters(filter).build();

            mvc.perform(get("/orders")).andExpect(status().isUnauthorized());
            mvc.perform(get("/orders").header("Authorization", "Bearer ag_at_reader")).andExpect(status().isOk());
            mvc.perform(get("/orders/write").header("Authorization", "Bearer ag_at_reader")).andExpect(status().isForbidden());
        }
    }

    @Test
    void withoutAspectJStartupFailsNamingTheStarter() {
        assertThat(HAS_ASPECTJ).as("AspectJ on the classpath").isEqualTo(EXPECT_ASPECTJ);
        if (EXPECT_ASPECTJ) {
            return;
        }
        assertThatThrownBy(EnforcementSmokeTest::start)
                .rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring-boot-starter-aop")
                .hasMessageContaining("spring-boot-starter-aspectj");
    }
}
