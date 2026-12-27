package com.agentadmit;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One agent call {@link CallerConsentFilter} verified and permitted, kept on
 * the request while the chain behind that filter runs (2.1.0). An
 * {@link AgentAdmitFilter} behind it that would make exactly the same verify
 * call uses this answer, so the user's limits are spent once per call.
 */
final class ConsentedCall {

    /** Request attribute holding the call; removed with every other verification attribute. */
    static final String ATTRIBUTE = "agentadmit.consentedCall";

    private final IntrospectionClient client;
    private final Object verifiedCall;
    private final DispatcherType dispatch;
    private final String attestationId;
    private final String scopeUsed;
    private final String auditRowId;
    private final Map<String, Object> attributes = new LinkedHashMap<>();
    private final AtomicBoolean claimed = new AtomicBoolean();
    private volatile boolean ended;

    /**
     * Record the call whose attributes the consent filter has just written.
     *
     * @param scopeUsed the scope the verify call declared, or {@code null} for none
     */
    ConsentedCall(IntrospectionClient client, HttpServletRequest request, String scopeUsed, String auditRowId) {
        this.client = client;
        this.verifiedCall = request.getAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE);
        this.dispatch = request.getDispatcherType();
        this.attestationId = VerifyTelemetry.actionAttestationId(request);
        this.scopeUsed = scopeUsed;
        this.auditRowId = auditRowId;
        for (String name : AgentAdmitFilter.VERIFICATION_ATTRIBUTES) {
            Object value = request.getAttribute(name);
            // A copy: the list handed to the app may be changed by it.
            if (value instanceof java.util.List<?> list) value = new java.util.ArrayList<>(list);
            if (value != null) attributes.put(name, value);
        }
        attributes.put(ATTRIBUTE, this);
        request.setAttribute(ATTRIBUTE, this);
    }

    /** The live call of this same dispatch, client, token, method, address and attestation, or {@code null}. */
    static ConsentedCall of(HttpServletRequest request, IntrospectionClient client, String token) {
        return request.getAttribute(ATTRIBUTE) instanceof ConsentedCall call
            && !call.ended
            && call.client == client
            && call.dispatch == request.getDispatcherType()
            && java.util.Objects.equals(call.attestationId, VerifyTelemetry.actionAttestationId(request))
            && AgentAdmitFilter.isSameCall(call.verifiedCall, request, token)
            ? call : null;
    }

    /**
     * True when a verify call declaring {@code scope} would ask nothing this
     * one did not: the same scope, or none at all.
     */
    boolean answersFor(String scope) {
        return scope == null || scope.isBlank() || scope.equals(scopeUsed);
    }

    /** Put back what the consent filter wrote, whatever was changed since. */
    void publish(HttpServletRequest request) {
        attributes.forEach(request::setAttribute);
    }

    String auditRowId() {
        return auditRowId;
    }

    /** True once: the row of this call has one reporter, the first filter that asks. */
    boolean claimReport() {
        return claimed.compareAndSet(false, true);
    }

    /** The chain behind the consent filter has returned: the call answers for nothing any more. */
    void end() {
        ended = true;
    }
}
