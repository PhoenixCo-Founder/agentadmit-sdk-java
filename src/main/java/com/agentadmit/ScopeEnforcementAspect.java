package com.agentadmit;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;

/**
 * AOP aspect that intercepts methods annotated with {@link RequireScope} or
 * {@link RequireScopeIfAgent} and enforces scope requirements against the
 * scopes granted in the validated AgentAdmit token. Also intercepts
 * {@link RequirePresence} and enforces human-presence verification on the
 * validated connection.
 */
@Aspect
@Component
public class ScopeEnforcementAspect {

    /** Create a new scope enforcement aspect. */
    public ScopeEnforcementAspect() {}

    /**
     * Enforce scope on methods annotated with {@link RequireScope}.
     * Returns 401 if no agent token is present, or 403 if the required scope is missing.
     *
     * @param joinPoint    the intercepted method invocation
     * @param requireScope the annotation carrying the required scope value
     * @return the method result if scope is satisfied, or {@code null} after writing an error response
     * @throws Throwable if the underlying method throws
     */
    @Around("@annotation(requireScope)")
    public Object enforceScope(ProceedingJoinPoint joinPoint, RequireScope requireScope) throws Throwable {
        HttpServletRequest request = getCurrentRequest();
        String authType = (String) request.getAttribute("agentadmit.authType");

        if (!"agent".equals(authType)) {
            // No agent token — return 401
            HttpServletResponse response = getCurrentResponse();
            response.setStatus(401);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"invalid_token\",\"error_description\":\"AgentAdmit token required\"}");
            return null;
        }

        return checkScopeAndProceed(joinPoint, requireScope.value(), request);
    }

    /**
     * Enforce scope only when the request carries an agent token.
     * Regular (non-agent) requests pass through without scope enforcement.
     *
     * @param joinPoint          the intercepted method invocation
     * @param requireScopeIfAgent the annotation carrying the required scope value
     * @return the method result, or {@code null} after writing an error response
     * @throws Throwable if the underlying method throws
     */
    @Around("@annotation(requireScopeIfAgent)")
    public Object enforceScopeIfAgent(ProceedingJoinPoint joinPoint, RequireScopeIfAgent requireScopeIfAgent) throws Throwable {
        HttpServletRequest request = getCurrentRequest();
        String authType = (String) request.getAttribute("agentadmit.authType");

        if (!"agent".equals(authType)) {
            // Not an agent — pass through without scope enforcement
            return joinPoint.proceed();
        }

        return checkScopeAndProceed(joinPoint, requireScopeIfAgent.value(), request);
    }

    /**
     * Enforce human-presence verification on methods annotated with
     * {@link RequirePresence}. Returns 401 if no agent token is present
     * (mirroring {@link RequireScope}), or 403 {@code presence_required}
     * when the connection was minted without a completed presence
     * ceremony. Fails closed: absent, unverified, or malformed presence
     * data all deny, including responses from servers that predate the
     * presence feature.
     *
     * @param joinPoint       the intercepted method invocation
     * @param requirePresence the annotation marking the guarded method
     * @return the method result if presence is verified, or {@code null} after writing an error response
     * @throws Throwable if the underlying method throws
     */
    @Around("@annotation(requirePresence)")
    public Object enforcePresence(ProceedingJoinPoint joinPoint, RequirePresence requirePresence) throws Throwable {
        HttpServletRequest request = getCurrentRequest();
        String authType = (String) request.getAttribute("agentadmit.authType");

        if (!"agent".equals(authType)) {
            // No agent token: return 401, same posture as RequireScope
            HttpServletResponse response = getCurrentResponse();
            response.setStatus(401);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"invalid_token\",\"error_description\":\"AgentAdmit token required\"}");
            return null;
        }

        Object presence = request.getAttribute("agentadmit.presence");
        if (!(presence instanceof Presence p) || !p.isVerified()) {
            HttpServletResponse response = getCurrentResponse();
            response.setStatus(403);
            response.setContentType("application/json");
            response.getWriter().write(
                "{\"error\":\"presence_required\"," +
                "\"error_description\":\"This action requires a connection authorized with human presence verification.\"}"
            );
            return null;
        }

        return joinPoint.proceed();
    }

    @SuppressWarnings("unchecked")
    private Object checkScopeAndProceed(ProceedingJoinPoint joinPoint, String requiredScope, HttpServletRequest request) throws Throwable {
        List<String> scopes = (List<String>) request.getAttribute("agentadmit.scopes");

        if (scopes == null || !scopes.contains(requiredScope)) {
            HttpServletResponse response = getCurrentResponse();
            response.setStatus(403);
            response.setContentType("application/json");
            response.getWriter().write(
                "{\"error\":\"insufficient_scope\"," +
                "\"required_scope\":\"" + requiredScope + "\"," +
                "\"granted_scopes\":" + (scopes != null ? scopes.toString() : "[]") + "," +
                "\"message\":\"This action requires '" + requiredScope + "' scope.\"}"
            );
            return null;
        }

        // 2.1.0: on a forScopes filter, a handler whose scope is in the set
        // runs only when the filter verified the call with that same scope.
        // Otherwise the lookup before dispatch failed or found another
        // handler, and the amount, summary and digest of this call were never
        // sent: the call is refused, never run on the standing grant alone.
        // The same holds for any call whose verify carried an amount: the
        // amount was confirmed for the declared scope, not for another one.
        Object bodyScopes = request.getAttribute(AgentAdmitFilter.ACTION_BODY_SCOPES_ATTRIBUTE);
        boolean scopeMustMatch =
            (bodyScopes instanceof java.util.Set<?> set && set.contains(requiredScope))
            || Boolean.TRUE.equals(request.getAttribute(AgentAdmitFilter.ACTION_MONEY_SENT_ATTRIBUTE));
        if (scopeMustMatch
                && !requiredScope.equals(request.getAttribute(AgentAdmitFilter.DECLARED_SCOPE_ATTRIBUTE))) {
            HttpServletResponse response = getCurrentResponse();
            response.setStatus(500);
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write(
                "{\"error\":\"server_error\"," +
                "\"error_description\":\"The scope of this route was not determined before verification, so the call was refused.\"}"
            );
            return null;
        }

        return joinPoint.proceed();
    }

    private HttpServletRequest getCurrentRequest() {
        ServletRequestAttributes attrs = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attrs == null) throw new IllegalStateException("No request context");
        return attrs.getRequest();
    }

    private HttpServletResponse getCurrentResponse() {
        ServletRequestAttributes attrs = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attrs == null) throw new IllegalStateException("No request context");
        return attrs.getResponse();
    }
}
