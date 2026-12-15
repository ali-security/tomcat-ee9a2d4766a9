/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http11;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.tomcat.util.http.parser.HttpParser;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Regression tests for CVE-2024-21733. The {@link Http11InputBuffer} (and its
 * buffer) is re-used by the processor for many connections. If an I/O error
 * occurs while reading from the socket, the buffer must be returned to a
 * consistent state. Otherwise data from a request previously processed by the
 * same processor (possibly for a different user) is exposed as if it had been
 * sent by the current client.
 */
public class TestHttp11InputBufferReadError {

    private static final String CRLF = "\r\n";

    private static final String SECRET = "JSESSIONID=VICTIM-SESSION-0123456789ABCDEF";

    private static final String VICTIM_REQUEST =
            "GET /private/account HTTP/1.1" + CRLF +
            "Host: localhost" + CRLF +
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101" + CRLF +
            "Accept: text/html,application/xhtml+xml,application/xml" + CRLF +
            "Cookie: " + SECRET + CRLF +
            "Authorization: Basic dmljdGltOnBhc3N3b3Jk" + CRLF +
            CRLF;

    private static final String ATTACKER_REQUEST =
            "POST / HTTP/1.1" + CRLF +
            "Host: localhost" + CRLF +
            "Content-Length: 100" + CRLF +
            CRLF;


    @Test
    public void testBodyReadAfterReadErrorDoesNotExposeStaleData() throws Exception {
        Request request = new Request();
        Http11InputBuffer inputBuffer = createInputBufferUsedByVictim(request);

        // The recycled processor is then used for the attacker's connection
        inputBuffer.init(new TesterSocketWrapper(ATTACKER_REQUEST));
        Assert.assertTrue(inputBuffer.parseRequestLine(false, 20000, 20000));
        Assert.assertTrue(inputBuffer.parseHeaders());
        Assert.assertEquals("POST", request.method().toString());

        TesterApplicationBufferHandler handler = new TesterApplicationBufferHandler();

        // The client goes away (or times out) before sending the request body
        try {
            inputBuffer.doRead(handler);
            Assert.fail("Expected an IOException");
        } catch (IOException expected) {
            // Expected
        }

        // Any further attempt to read the request body (by the application or
        // when the container swallows the remainder of the body) must not
        // return data that was never sent by this client
        String leaked = null;
        try {
            int read = inputBuffer.doRead(handler);
            if (read > 0) {
                ByteBuffer bb = handler.getByteBuffer();
                leaked = new String(bb.array(), bb.arrayOffset() + bb.position(), read,
                        StandardCharsets.ISO_8859_1);
            }
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertNull("Stale data exposed after read error [" + leaked + "]", leaked);
    }


    @Test
    public void testRequestLineReadErrorDoesNotExposeStaleData() throws Exception {
        Request request = new Request();
        Http11InputBuffer inputBuffer = createInputBufferUsedByVictim(request);

        // The recycled processor is then used for the attacker's connection
        // which fails before any data is received
        inputBuffer.init(new TesterSocketWrapper(""));
        try {
            inputBuffer.parseRequestLine(false, 20000, 20000);
            Assert.fail("Expected an IOException");
        } catch (IOException expected) {
            // Expected
        }

        // No data has been received for this connection
        Assert.assertEquals(0, inputBuffer.getByteBuffer().remaining());

        // The previous user's request must not be presented as a request
        // received on this connection
        boolean parsed = false;
        try {
            parsed = inputBuffer.parseRequestLine(false, 20000, 20000);
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertFalse("Stale request [" + request.requestURI() + "] parsed after read error", parsed);
    }


    private static Http11InputBuffer createInputBufferUsedByVictim(Request request) throws IOException {
        Http11InputBuffer inputBuffer = new Http11InputBuffer(request, 8 * 1024, true, new HttpParser(null, null));

        // A previous request on a different connection, processed by the same
        // processor
        inputBuffer.init(new TesterSocketWrapper(VICTIM_REQUEST));
        Assert.assertTrue(inputBuffer.parseRequestLine(false, 20000, 20000));
        Assert.assertTrue(inputBuffer.parseHeaders());
        Assert.assertEquals("/private/account", request.requestURI().toString());

        // That connection closes and the processor is recycled
        inputBuffer.recycle();
        return inputBuffer;
    }


    private static class TesterApplicationBufferHandler implements ApplicationBufferHandler {

        private ByteBuffer byteBuffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            byteBuffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return byteBuffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} that provides the given data and then
     * fails all subsequent reads as it would if the client closed the
     * connection or a read timeout occurred.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final ByteBuffer data;

        TesterSocketWrapper(String data) {
            super(null, new NioEndpoint());
            socketBufferHandler = new SocketBufferHandler(8 * 1024, 8 * 1024, false);
            this.data = ByteBuffer.wrap(data.getBytes(StandardCharsets.ISO_8859_1));
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return read(block, ByteBuffer.wrap(b, off, len));
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            if (!data.hasRemaining()) {
                throw new IOException("Connection reset by peer");
            }
            int len = Math.min(data.remaining(), to.remaining());
            ByteBuffer src = data.duplicate();
            src.limit(src.position() + len);
            to.put(src);
            data.position(data.position() + len);
            return len;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return data.hasRemaining();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard
            from.position(from.limit());
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
