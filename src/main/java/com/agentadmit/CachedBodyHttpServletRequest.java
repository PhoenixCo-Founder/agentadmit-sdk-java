package com.agentadmit;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * Request wrapper that reads the body ONCE, keeps the raw bytes, and replays
 * them to everything downstream.
 *
 * <p>Confirm-each-time (1.11.0) needs the raw body twice: the filter digests
 * it for the verify call, and your controller still has to be able to read it.
 * A servlet body is a one-shot stream, so the filter wraps the request in this
 * before touching it and passes the wrapper down the chain.
 */
class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

    private final byte[] body;

    /**
     * Drain and cache the request body.
     *
     * @param request the request to wrap
     * @throws IOException if the body cannot be read
     */
    CachedBodyHttpServletRequest(HttpServletRequest request) throws IOException {
        this(request, AgentAdmitFilter.DEFAULT_MAX_ACTION_BODY_BYTES);
    }

    /**
     * Drain and cache the request body, refusing one larger than
     * {@code maxBytes} BEFORE it is buffered (2.1.0): a declared
     * Content-Length over the limit is refused unread, and the stream is read
     * with one byte of look-ahead past the limit. A body shorter than its
     * declared Content-Length (cut short, or already read by an earlier
     * filter) is an error, never a prefix passed on.
     *
     * @param request  the request to wrap
     * @param maxBytes the largest body accepted
     * @throws BodyTooLargeException when the body is over the limit
     * @throws IOException if the body cannot be read whole
     */
    CachedBodyHttpServletRequest(HttpServletRequest request, long maxBytes) throws IOException {
        super(request);
        long declared = request.getContentLengthLong();
        if (declared > maxBytes) {
            throw new BodyTooLargeException();
        }
        try (InputStream in = request.getInputStream()) {
            if (in == null) {
                if (declared > 0) {
                    throw new IOException("request body stream missing");
                }
                this.body = new byte[0];
            } else {
                byte[] read = in.readNBytes((int) Math.min(maxBytes + 1, AgentAdmitFilter.MAX_SETTABLE_BODY_BYTES + 1));
                if (read.length > maxBytes) {
                    throw new BodyTooLargeException();
                }
                if (declared >= 0 && read.length != declared) {
                    throw new IOException("request body shorter than its Content-Length");
                }
                this.body = read;
            }
        }
    }

    /** The body is larger than the configured limit. */
    static final class BodyTooLargeException extends IOException {
        BodyTooLargeException() {
            super("request body over the limit");
        }
    }

    /**
     * The raw body bytes exactly as they arrived — what the digest commits to.
     *
     * @return the cached body (never {@code null}; empty for a bodyless request)
     */
    byte[] cachedBody() {
        return body;
    }

    /** {@inheritDoc} */
    @Override
    public ServletInputStream getInputStream() {
        ByteArrayInputStream replay = new ByteArrayInputStream(body);
        return new ServletInputStream() {
            @Override public boolean isFinished() { return replay.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener readListener) { /* blocking replay only */ }
            @Override public int read() { return replay.read(); }
            @Override public int read(byte[] b, int off, int len) { return replay.read(b, off, len); }
            @Override public int available() { return replay.available(); }
        };
    }

    /** {@inheritDoc} */
    @Override
    public BufferedReader getReader() {
        String encoding = getCharacterEncoding();
        Charset charset = StandardCharsets.UTF_8;
        if (encoding != null) {
            try {
                charset = Charset.forName(encoding);
            } catch (RuntimeException e) {
                charset = StandardCharsets.UTF_8;
            }
        }
        return new BufferedReader(new InputStreamReader(new ByteArrayInputStream(body), charset));
    }
}
