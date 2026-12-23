package com.agentadmit;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

/**
 * Request wrapper that remembers whether asynchronous processing was started
 * through it (2.1.0). {@link AgentAdmitFilter} passes one down the chain of a
 * call it will report an outcome for: a servlet can start async and request
 * its own dispatch before the chain returns, and some containers stop
 * reporting {@code isAsyncStarted()} from that moment, so the request alone
 * no longer says that the status seen when the chain returns is not final.
 * Everything else is the wrapped request's own behavior.
 */
class AsyncTrackingHttpServletRequest extends HttpServletRequestWrapper {

    private volatile boolean asyncStarted;

    AsyncTrackingHttpServletRequest(HttpServletRequest request) {
        super(request);
    }

    /** True once a {@code startAsync} call through this wrapper has returned. */
    boolean asyncStartedDuringPass() {
        return asyncStarted;
    }

    /** {@inheritDoc} */
    @Override
    public AsyncContext startAsync() throws IllegalStateException {
        // The wrapped request starts it, with the request and response it
        // would have used without this wrapper.
        AsyncContext context = super.startAsync();
        asyncStarted = true;
        return context;
    }

    /** {@inheritDoc} */
    @Override
    public AsyncContext startAsync(ServletRequest servletRequest, ServletResponse servletResponse)
            throws IllegalStateException {
        AsyncContext context = super.startAsync(servletRequest, servletResponse);
        asyncStarted = true;
        return context;
    }
}
