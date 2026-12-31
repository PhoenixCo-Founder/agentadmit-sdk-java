package com.agentadmit;

import jakarta.servlet.DispatcherType;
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
 * <p>The answer is used in a {@code REQUEST} dispatch only, of which a request
 * has one. A forward or an include can hold another that looks like it, down
 * to the request object where a container uses the same one again, so in those
 * each filter verifies. Which filters accepted the call is kept in every
 * dispatch: none of them verifies the dispatch that renders its result.
 */
final class ConsentedCall {

    /** Request attribute holding the call; removed with every other verification attribute. */
    static final String ATTRIBUTE = "agentadmit.consentedCall";

    /**
     * Request attribute holding the call for {@link #inFrontOf}. It is no
     * verification attribute: {@link CallerConsentFilter} sets it around its
     * chain, and no pass behind that filter removes it, a refused one included.
     */
    static final String FRONT_ATTRIBUTE = "agentadmit.consentGateInFront";

    private final IntrospectionClient client;
    private final Object verifiedCall;
    private final String attestationId;
    private final String scopeUsed;
    private final String auditRowId;
    private final Map<String, Object> attributes = new LinkedHashMap<>();
    private final AtomicBoolean claimed = new AtomicBoolean();
    private final Set<Object> sharers =
        Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private volatile boolean superseded;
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

    /**
     * The live call a consent filter in front let through for this token, or
     * {@code null}. It answers nothing: it only makes the verify call of the
     * filter that asks stricter, so the address does not matter.
     */
    static ConsentedCall inFrontOf(HttpServletRequest request, String token) {
        return request.getAttribute(FRONT_ATTRIBUTE) instanceof ConsentedCall call
            && !call.ended
            && AgentAdmitFilter.isSameToken(call.verifiedCall, token)
            ? call : null;
    }

    /** The data owner of this call, as the hosted service named them. */
    Object owner() {
        return attributes.get("agentadmit.userId");
    }

    /** Write the class and the verdict the consent filter went by, which may be a scope group's. */
    void publishDecision(HttpServletRequest request) {
        for (String name : List.of("agentadmit.callerClass", "agentadmit.consent")) {
            request.setAttribute(name, copyOf(attributes.get(name)));
        }
    }

    /**
     * The live call of this same client, token, method, address and
     * attestation, or {@code null}. Whether its answer may be used is for
     * {@link #answersFor}.
     */
    static ConsentedCall of(HttpServletRequest request, IntrospectionClient client, String token) {
        return request.getAttribute(ATTRIBUTE) instanceof ConsentedCall call
            && !call.ended
            && call.client == client
            && java.util.Objects.equals(call.attestationId, VerifyTelemetry.actionAttestationId(request))
            && AgentAdmitFilter.isSameCall(call.verifiedCall, request, token)
            ? call : null;
    }

    /**
     * {@code filter}, behind the consent filter, verified and accepted this
     * same call itself, since its verify asked more (another scope, a summary,
     * money) or this is a forward or an include. Nothing goes by the consent
     * filter's answer from here on, but while the chain runs the request keeps
     * who accepted the call: the dispatch that renders its asynchronous result
     * is verified by none of them.
     */
    void supersededBy(Object filter, HttpServletRequest request) {
        superseded = true;
        sharers.add(filter);
        request.setAttribute(ATTRIBUTE, this);
    }

    /**
     * True in a {@code REQUEST} dispatch when a verify call declaring
     * {@code scope} would ask nothing this one did not (the same scope, or
     * none at all) and no filter has verified the call again since.
     */
    boolean answersFor(HttpServletRequest request, String scope) {
        return !superseded
            && request.getDispatcherType() == DispatcherType.REQUEST
            && (scope == null || scope.isBlank() || scope.equals(scopeUsed));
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
