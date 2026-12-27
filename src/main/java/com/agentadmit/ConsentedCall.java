package com.agentadmit;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServletRequest;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One agent call {@link CallerConsentFilter} verified and permitted, kept on
 * the request while the chain behind that filter runs (2.1.0). An
 * {@link AgentAdmitFilter} behind it that would make exactly the same verify
 * call uses this answer, so the user's limits are spent once per call.
 *
 * <p>Only within the dispatch the consent filter verified. A request has one
 * {@code REQUEST} dispatch. A {@code FORWARD} can hold another that looks
 * like it (type, address, query), so there the filter behind has to receive
 * the very request object the consent filter handed on, and goes by the call
 * once. Includes, error and async dispatches are verified by each filter.
 */
final class ConsentedCall {

    /** Request attribute holding the call; removed with every other verification attribute. */
    static final String ATTRIBUTE = "agentadmit.consentedCall";

    private final IntrospectionClient client;
    private final Object verifiedCall;
    private final String attestationId;
    private final String scopeUsed;
    private final String auditRowId;
    private final Map<String, Object> attributes = new LinkedHashMap<>();
    private final AtomicBoolean claimed = new AtomicBoolean();
    private final Set<Object> sharers =
        Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final DispatcherType dispatch;
    private volatile ServletRequest handedOn;
    private volatile boolean ended;

    /**
     * Record the call whose attributes the consent filter has just written.
     *
     * @param filter    the consent filter that made the verify call
     * @param scopeUsed the scope the verify call declared, or {@code null} for none
     */
    ConsentedCall(Object filter, IntrospectionClient client, HttpServletRequest request, String scopeUsed,
                  String auditRowId) {
        this.sharers.add(filter);
        this.client = client;
        this.dispatch = request.getDispatcherType();
        this.verifiedCall = request.getAttribute(AgentAdmitFilter.VERIFIED_CALL_ATTRIBUTE);
        this.attestationId = VerifyTelemetry.actionAttestationId(request);
        this.scopeUsed = scopeUsed;
        this.auditRowId = auditRowId;
        for (String name : AgentAdmitFilter.VERIFICATION_ATTRIBUTES) {
            Object value = request.getAttribute(name);
            if (value != null) attributes.put(name, copyOf(value));
        }
        attributes.put(ATTRIBUTE, this);
        request.setAttribute(ATTRIBUTE, this);
    }

    /** The request object the consent filter passes down its chain. */
    void handOn(ServletRequest request) {
        handedOn = request;
    }

    /**
     * The live call of this same dispatch, client, token, method, address and
     * attestation that {@code filter} may go by, or {@code null}.
     */
    static ConsentedCall of(HttpServletRequest request, IntrospectionClient client, String token, Object filter) {
        return request.getAttribute(ATTRIBUTE) instanceof ConsentedCall call
            && !call.ended
            && call.client == client
            && call.isDispatchOf(request, filter)
            && java.util.Objects.equals(call.attestationId, VerifyTelemetry.actionAttestationId(request))
            && AgentAdmitFilter.isSameCall(call.verifiedCall, request, token)
            ? call : null;
    }

    private boolean isDispatchOf(HttpServletRequest request, Object filter) {
        if (request.getDispatcherType() != dispatch) return false;
        return dispatch == DispatcherType.REQUEST
            || (dispatch == DispatcherType.FORWARD && request == handedOn && !sharers.contains(filter));
    }

    /**
     * {@code filter}, behind the consent filter, verified this same call
     * itself, since its verify asked more (another scope, a summary, money).
     * Nothing goes by the consent filter's answer from here on, but the
     * dispatch that renders the call's asynchronous result is verified by
     * neither.
     */
    void verifiedAgainBy(Object filter, HttpServletRequest request) {
        ended = true;
        sharers.add(filter);
        request.setAttribute(ATTRIBUTE, this);
    }

    /**
     * True when a verify call declaring {@code scope} would ask nothing this
     * one did not: the same scope, or none at all.
     */
    boolean answersFor(String scope) {
        return scope == null || scope.isBlank() || scope.equals(scopeUsed);
    }

    /**
     * Put back what the consent filter wrote, whatever was changed since, for
     * a filter that goes by this call. The app gets copies of its own.
     */
    void publish(HttpServletRequest request, Object filter) {
        sharers.add(filter);
        attributes.forEach((name, value) -> request.setAttribute(name, copyOf(value)));
    }

    /** True when {@code filter} accepted the call this request still carries, also after its end. */
    static boolean isSharedBy(HttpServletRequest request, Object filter) {
        return request.getAttribute(ATTRIBUTE) instanceof ConsentedCall call && call.sharers.contains(filter);
    }

    /** Lists and maps, which an app can change, are copied to any depth. */
    private static Object copyOf(Object value) {
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) copy.add(copyOf(item));
            return copy;
        }
        if (value instanceof Map<?, ?> map) {
            Map<Object, Object> copy = new LinkedHashMap<>();
            map.forEach((key, item) -> copy.put(key, copyOf(item)));
            return copy;
        }
        return value;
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
