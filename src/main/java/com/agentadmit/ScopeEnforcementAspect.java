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
 *
 * <p>A refusal stays a refusal (2.1.0) even when the handler method carries
 * {@code @ResponseStatus}, which Spring MVC applies after the method
 * returns. The refusal is written and flushed, which commits it on a plain
 * response. Behind Spring's {@code ContentCachingResponseWrapper} (the
 * {@code ShallowEtagHeaderFilter}, logging filters), whose flush does
 * nothing, the body cached so far is copied to the wrapped response and
 * committed there; a filter that reads the cached body afterwards finds it
 * empty for a refused call. Behind any other response that is still not
 * committed after the flush, the advice throws a
 * {@code ResponseStatusException} with the refusal's status instead of
 * returning, so the handler's success status is never applied: the status is
 * then answered by Spring's exception handling ({@code sendError}, without
 * the JSON body), or by the app's own handler for that exception. One more
 * case: a {@code @ResponseStatus} with a {@code reason} makes Spring call
 * {@code sendError} on the committed response, which throws
 * {@code IllegalStateException}; the caller still receives the refusal and
 * the handler does not run.
 */
@Aspect
@Component
public class ScopeEnforcementAspect {

    private static final com.fasterxml.jackson.databind.ObjectMapper JSON =
        new com.fasterxml.jackson.databind.ObjectMapper();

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
            return refuse(401, "application/json", "{\"error\":\"invalid_token\",\"error_description\":\"AgentAdmit token required\"}");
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
            return refuse(401, "application/json", "{\"error\":\"invalid_token\",\"error_description\":\"AgentAdmit token required\"}");
        }

        Object presence = request.getAttribute("agentadmit.presence");
        if (!(presence instanceof Presence p) || !p.isVerified()) {
            return refuse(403, "application/json",
                "{\"error\":\"presence_required\"," +
                "\"error_description\":\"This action requires a connection authorized with human presence verification.\"}");
        }

        return joinPoint.proceed();
    }

    @SuppressWarnings("unchecked")
    private Object checkScopeAndProceed(ProceedingJoinPoint joinPoint, String requiredScope, HttpServletRequest request) throws Throwable {
        List<String> scopes = (List<String>) request.getAttribute("agentadmit.scopes");

        if (scopes == null || !scopes.contains(requiredScope)) {
            // Built as JSON: scope names are the app's and the token's own
            // strings (before 2.1.0 the granted list was written unquoted,
            // which no JSON parser reads once it holds a scope).
            java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
            out.put("error", "insufficient_scope");
            out.put("required_scope", requiredScope);
            out.put("granted_scopes", scopes != null ? scopes : List.of());
            out.put("message", "This action requires '" + requiredScope + "' scope.");
            return refuse(403, "application/json;charset=UTF-8", JSON.writeValueAsString(out));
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
            return refuse(500, "application/json;charset=UTF-8",
                "{\"error\":\"server_error\"," +
                "\"error_description\":\"The scope of this route was not determined before verification, so the call was refused.\"}");
        }

        return joinPoint.proceed();
    }

    /** The reason of the exception a refusal ends in when it cannot be committed. */
    static final String UNCOMMITTED_REFUSAL_REASON = "AgentAdmit refused this call.";

    /**
     * Write a refusal and COMMIT it. Spring MVC applies a handler method's
     * own {@code @ResponseStatus} after the method returns, and this advice
     * returns in the handler's place: uncommitted, a refusal on a handler
     * annotated {@code @ResponseStatus(CREATED)} left as 201. A committed
     * response keeps the status and body written here.
     *
     * <p>{@code flushBuffer()} commits a plain response. Spring's
     * {@code ContentCachingResponseWrapper} ignores it, so each such wrapper
     * around the response has its cached body copied to the response it
     * wraps, which commits it. A response still uncommitted after that sits
     * behind a buffer this code does not know: the refusal is taken back out
     * of the buffer and thrown as a {@code ResponseStatusException}, because
     * returning would let MVC apply the handler's success status.
     */
    private Object refuse(int status, String contentType, String body) throws java.io.IOException {
        HttpServletResponse response = getCurrentResponse();
        response.setStatus(status);
        response.setContentType(contentType);
        response.getWriter().write(body);
        response.flushBuffer();
        jakarta.servlet.ServletResponse layer = response;
        while (!response.isCommitted() && layer != null) {
            org.springframework.web.util.ContentCachingResponseWrapper caching =
                org.springframework.web.util.WebUtils.getNativeResponse(
                    layer, org.springframework.web.util.ContentCachingResponseWrapper.class);
            if (caching == null) break;
            caching.copyBodyToResponse();
            layer = caching.getResponse();
        }
        if (!response.isCommitted()) {
            try {
                response.resetBuffer();
            } catch (IllegalStateException e) {
                // committed after all: the refusal is on its way as written
                return null;
            }
            throw new org.springframework.web.server.ResponseStatusException(
                status, UNCOMMITTED_REFUSAL_REASON, null);
        }
        return null;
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
