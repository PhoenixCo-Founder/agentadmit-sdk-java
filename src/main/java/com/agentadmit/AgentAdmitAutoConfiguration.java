package com.agentadmit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Spring Boot auto-configuration for AgentAdmit SDK.
 *
 * <p>The SDK declares Spring as an optional dependency: the host app's own
 * Spring Boot version (3.5.x or 4.x) is what runs. This class therefore only
 * activates the parts whose classes the app actually has:
 * <ul>
 *   <li>In any Spring Boot app: {@link AgentAdmitConfig}, {@link IntrospectionClient},
 *       {@link AlertsClient} and {@link TokensClient}.</li>
 *   <li>In a servlet (Spring MVC) web app: also the filter, the required-scope
 *       resolver and the {@link ScopeEnforcementAspect}.</li>
 * </ul>
 *
 * <p><b>Fails closed on scope enforcement.</b> {@link RequireScope},
 * {@link RequireScopeIfAgent} and {@link RequirePresence} are enforced only by
 * the AspectJ aspect. In a servlet app without AspectJ on the classpath those
 * endpoints would accept a valid token of any scope, so startup stops with an
 * {@link IllegalStateException} that names the dependency to add
 * ({@code spring-boot-starter-aop} on Spring Boot 3.x,
 * {@code spring-boot-starter-aspectj} on Spring Boot 4.x) instead of backing off
 * silently.
 *
 * <p>Each bean is guarded by {@link ConditionalOnMissingBean} so that a
 * consumer-provided definition takes precedence (no double-registration when
 * the consumer also component-scans the package).
 *
 * <p>Logs one INFO line on startup to confirm that enforcement is active.
 */
@AutoConfiguration
@EnableConfigurationProperties(AgentAdmitConfig.class)
public class AgentAdmitAutoConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(AgentAdmitAutoConfiguration.class);

    static final String ASPECTJ_MISSING_MESSAGE =
            "AgentAdmit: @RequireScope, @RequireScopeIfAgent and @RequirePresence are enforced by an "
            + "AspectJ aspect, and AspectJ (org.aspectj:aspectjweaver) is not on the classpath. Without it "
            + "those endpoints would accept a valid AgentAdmit token of any scope, so startup stops here. "
            + "Add spring-boot-starter-aop (Spring Boot 3.x) or spring-boot-starter-aspectj "
            + "(Spring Boot 4.x) to your build.";

    /** Created by Spring Boot through the auto-configuration imports file. */
    public AgentAdmitAutoConfiguration() {
    }

    /**
     * Register {@link IntrospectionClient} as a bean if not already present.
     *
     * @param config AgentAdmit configuration
     * @return the introspection client bean
     */
    @Bean
    @ConditionalOnMissingBean
    public IntrospectionClient agentAdmitIntrospectionClient(AgentAdmitConfig config) {
        return new IntrospectionClient(config);
    }

    /**
     * Register {@link AlertsClient} as a bean if not already present.
     *
     * @param config AgentAdmit configuration
     * @return the alerts client bean
     */
    @Bean
    @ConditionalOnMissingBean
    public AlertsClient agentAdmitAlertsClient(AgentAdmitConfig config) {
        return new AlertsClient(config);
    }

    /**
     * Register {@link TokensClient} as a bean if not already present.
     *
     * @param config AgentAdmit configuration
     * @return the tokens client bean
     */
    @Bean
    @ConditionalOnMissingBean
    public TokensClient agentAdmitTokensClient(AgentAdmitConfig config) {
        return new TokensClient(config);
    }

    /**
     * Beans for a servlet (Spring MVC) web application: the filter and the
     * required-scope resolver. Inactive in non-web and reactive apps.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = {"jakarta.servlet.Filter", "org.springframework.web.servlet.DispatcherServlet"})
    static class ServletEnforcementConfiguration {

        /**
         * Register the default {@link RequiredScopeResolver} if not already
         * present: a {@link HandlerMappingScopeResolver} that reads
         * {@link RequireScope} / {@link RequireScopeIfAgent} off the Spring MVC
         * handler method mapped to the request, so the filter can declare
         * {@code scope_used} on the verify call. In a context without a
         * {@link RequestMappingHandlerMapping} the resolver resolves {@code null}
         * for every request and the field is simply omitted.
         *
         * @param handlerMappings lazily provides the MVC handler mapping when the
         *                        context has one
         * @return the required-scope resolver bean
         */
        @Bean
        @ConditionalOnMissingBean
        public RequiredScopeResolver agentAdmitRequiredScopeResolver(
                ObjectProvider<RequestMappingHandlerMapping> handlerMappings) {
            return new HandlerMappingScopeResolver(handlerMappings::getIfAvailable);
        }

        /**
         * Register {@link AgentAdmitFilter} as a bean if not already present.
         * Logs a confirmation that scope enforcement is active.
         *
         * @param config              AgentAdmit configuration
         * @param introspectionClient the introspection client
         * @param requiredScopeResolver resolver used to declare {@code scope_used}
         *                              audit telemetry on verify calls
         * @return the filter bean
         */
        @Bean
        @ConditionalOnMissingBean
        public AgentAdmitFilter agentAdmitFilter(AgentAdmitConfig config,
                                                  IntrospectionClient introspectionClient,
                                                  RequiredScopeResolver requiredScopeResolver) {
            AgentAdmitAutoConfiguration.logger.info("AgentAdmit scope enforcement is active (filter + aspect registered).");
            return new AgentAdmitFilter(config, introspectionClient, requiredScopeResolver);
        }

        /**
         * The scope-enforcement aspect, registered when AspectJ is present.
         */
        @Configuration(proxyBeanMethods = false)
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnClass(name = "org.aspectj.lang.annotation.Aspect")
        @EnableAspectJAutoProxy
        static class AspectEnforcementConfiguration {

            /**
             * Register {@link ScopeEnforcementAspect} as a bean if not already present.
             *
             * @return the scope enforcement aspect bean
             */
            @Bean
            @ConditionalOnMissingBean
            public ScopeEnforcementAspect agentAdmitScopeEnforcementAspect() {
                return new ScopeEnforcementAspect();
            }
        }

        /**
         * Stops startup when AspectJ is missing: without the aspect every
         * {@link RequireScope} endpoint would accept a token of any scope.
         * Carries the servlet condition itself too, so an app that
         * component-scans {@code com.agentadmit} gets the same behavior.
         */
        @Configuration(proxyBeanMethods = false)
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        @ConditionalOnMissingClass("org.aspectj.lang.annotation.Aspect")
        static class AspectJMissingConfiguration {

            AspectJMissingConfiguration() {
                throw new IllegalStateException(ASPECTJ_MISSING_MESSAGE);
            }
        }
    }
}
