package com.agentadmit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that AgentAdmitAutoConfiguration registers the required beans
 * when no consumer-provided beans are present, and does not double-register
 * when consumer beans are already in the context.
 */
class AgentAdmitAutoConfigurationTest {

    /** A servlet (Spring MVC) web application, as an app with spring-boot-starter-web is. */
    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AgentAdmitAutoConfiguration.class));

    /** A Spring Boot application that is not a web application. */
    private final ApplicationContextRunner nonWebRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AgentAdmitAutoConfiguration.class));

    @Test
    void autoConfigurationRegistersFilterAspectAndSupportingBeans() {
        contextRunner.run(ctx -> {
            assertThat(ctx).hasSingleBean(AgentAdmitConfig.class);
            assertThat(ctx).hasSingleBean(IntrospectionClient.class);
            assertThat(ctx).hasSingleBean(AgentAdmitFilter.class);
            assertThat(ctx).hasSingleBean(RequiredScopeResolver.class);
            assertThat(ctx).hasSingleBean(ScopeEnforcementAspect.class);
            assertThat(ctx).hasSingleBean(AlertsClient.class);
            assertThat(ctx).hasSingleBean(TokensClient.class);
        });
    }

    @Test
    void userProvidedFilterBeanIsNotOverridden() {
        AgentAdmitConfig cfg = new AgentAdmitConfig();
        cfg.setApiKey("aa_test_custom");
        IntrospectionClient client = new IntrospectionClient(cfg);
        AgentAdmitFilter userFilter = new AgentAdmitFilter(cfg, client);

        contextRunner
                .withBean(AgentAdmitFilter.class, () -> userFilter)
                .run(ctx -> {
                    // Only one filter -- the user-provided one.
                    assertThat(ctx).hasSingleBean(AgentAdmitFilter.class);
                    assertThat(ctx.getBean(AgentAdmitFilter.class)).isSameAs(userFilter);
                });
    }

    /**
     * Regression (1.10.0 pre-publish review): the filter gained a second
     * constructor; without @Autowired on the telemetry constructor, a
     * component-scanning consumer (no auto-configuration) crashes at
     * context refresh with BeanInstantiationException. @Nullable lets the
     * scope resolver be absent (scope_used omitted).
     */
    @Test
    void componentScannedFilterInstantiatesWithoutScopeResolverBean() {
        org.springframework.context.annotation.AnnotationConfigApplicationContext ctx =
                new org.springframework.context.annotation.AnnotationConfigApplicationContext();
        ctx.registerBean(AgentAdmitConfig.class, AgentAdmitConfig::new);
        ctx.registerBean(IntrospectionClient.class,
                () -> new IntrospectionClient(new AgentAdmitConfig()));
        ctx.register(AgentAdmitFilter.class);
        ctx.refresh();
        assertThat(ctx.getBean(AgentAdmitFilter.class)).isNotNull();
        ctx.close();
    }

    /**
     * 2.0.0: Spring is optional, so the auto-configuration may run in a Boot
     * app that is not a servlet web app. The clients register; the filter,
     * resolver and aspect do not, and startup does not fail.
     */
    @Test
    void nonWebApplicationGetsClientsOnly() {
        nonWebRunner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(AgentAdmitConfig.class);
            assertThat(ctx).hasSingleBean(IntrospectionClient.class);
            assertThat(ctx).hasSingleBean(AlertsClient.class);
            assertThat(ctx).hasSingleBean(TokensClient.class);
            assertThat(ctx).doesNotHaveBean(AgentAdmitFilter.class);
            assertThat(ctx).doesNotHaveBean(RequiredScopeResolver.class);
            assertThat(ctx).doesNotHaveBean(ScopeEnforcementAspect.class);
        });
    }

    /**
     * 2.0.0: a Boot app without the servlet API or Spring MVC on its classpath
     * (no spring-boot-starter-web) starts, with the clients only.
     */
    @Test
    void appWithoutServletOrSpringMvcStartsWithClientsOnly() {
        nonWebRunner
                .withClassLoader(new FilteredClassLoader("jakarta.servlet.", "org.springframework.web.servlet."))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(IntrospectionClient.class);
                    assertThat(ctx).doesNotHaveBean(AgentAdmitFilter.class);
                    assertThat(ctx).doesNotHaveBean(ScopeEnforcementAspect.class);
                });
    }

    /**
     * 2.0.0 fail-closed guard: in a servlet app without AspectJ the
     * {@code @RequireScope} aspect cannot run, so every scoped endpoint would
     * accept a token of any scope. Startup must stop and name the dependency
     * to add, never back off silently.
     */
    @Test
    void servletAppWithoutAspectJFailsStartupNamingTheStarter() {
        contextRunner
                .withClassLoader(new FilteredClassLoader("org.aspectj."))
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure())
                            .rootCause()
                            .isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("spring-boot-starter-aop")
                            .hasMessageContaining("spring-boot-starter-aspectj")
                            .hasMessageContaining("any scope");
                });
    }

    /** AspectJ absent but the app is not a servlet web app: nothing to enforce, no failure. */
    @Test
    void nonWebAppWithoutAspectJStarts() {
        nonWebRunner
                .withClassLoader(new FilteredClassLoader("org.aspectj."))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(IntrospectionClient.class);
                });
    }

    /**
     * An app that component-scans com.agentadmit picks up the nested
     * configuration classes directly; a non-web one without AspectJ must
     * still start (the guard applies to servlet apps only).
     */
    @Test
    void componentScannedNonWebAppWithoutAspectJStarts() {
        new ApplicationContextRunner()
                .withClassLoader(new FilteredClassLoader("org.aspectj."))
                .withUserConfiguration(AgentAdmitAutoConfiguration.ServletEnforcementConfiguration.AspectJMissingConfiguration.class)
                .run(ctx -> assertThat(ctx).hasNotFailed());
    }
}
