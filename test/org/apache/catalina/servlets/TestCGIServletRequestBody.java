/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.servlets;

import java.io.File;
import java.io.FileWriter;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.compat.JrePlatform;

/*
 * The CGI process must always receive the request body (if any) on stdin and
 * stdin must always be closed, regardless of whether the request declared a
 * content length. Otherwise a CGI script that reads stdin blocks forever,
 * pinning both the CGI process and the request processing thread.
 */
public class TestCGIServletRequestBody extends TomcatBaseTest {

    private static final String SCRIPT_NAME = "stdin.sh";
    private static final String BODY = "Hello CGI";

    // Long enough for the script to run, short enough to detect a hang
    private static final int SO_TIMEOUT = 15000;


    @Test
    public void testPostChunkedBody() throws Exception {
        // No Content-Length so CONTENT_LENGTH is empty in the CGI environment
        String[] request = new String[] {
                "POST /cgi/" + SCRIPT_NAME + " HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Content-Type: text/plain" + SimpleHttpClient.CRLF +
                "Transfer-Encoding: chunked" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF +
                Integer.toHexString(BODY.length()) + SimpleHttpClient.CRLF +
                BODY + SimpleHttpClient.CRLF +
                "0" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF };

        doTest(request, "STDIN[" + BODY + "]");
    }


    @Test
    public void testPostZeroContentLength() throws Exception {
        // Content-Length of zero is also mapped to an empty CONTENT_LENGTH
        String[] request = new String[] {
                "POST /cgi/" + SCRIPT_NAME + " HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Content-Type: text/plain" + SimpleHttpClient.CRLF +
                "Content-Length: 0" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF };

        doTest(request, "STDIN[]");
    }


    @Test
    public void testGetNoBody() throws Exception {
        // No request body is passed to the CGI process for GET requests
        String[] request = new String[] {
                "GET /cgi/" + SCRIPT_NAME + " HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF };

        doTest(request, "STDIN[]");
    }


    @Test
    public void testPostContentLengthBody() throws Exception {
        String[] request = new String[] {
                "POST /cgi/" + SCRIPT_NAME + " HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Content-Type: text/plain" + SimpleHttpClient.CRLF +
                "Content-Length: " + BODY.length() + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF +
                BODY };

        doTest(request, "STDIN[" + BODY + "]");
    }


    private void doTest(String[] request, String expectedBody) throws Exception {
        // The test script is a shell script
        Assume.assumeFalse("Test requires a POSIX shell", JrePlatform.IS_WINDOWS);

        Tomcat tomcat = getTomcatInstance();

        File appDir = new File(getTemporaryDirectory(), "cgistdin");
        Assert.assertTrue(appDir.mkdirs());
        addDeleteOnTearDown(appDir);

        File cgiDir = new File(appDir, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs());

        // Echo everything received on stdin until EOF
        File script = new File(cgiDir, SCRIPT_NAME);
        try (FileWriter fw = new FileWriter(script)) {
            fw.write("#!/bin/sh\n");
            fw.write("echo \"Content-Type: text/plain\"\n");
            fw.write("echo\n");
            fw.write("printf 'STDIN['\n");
            fw.write("cat\n");
            fw.write("printf ']'\n");
        }
        Assert.assertTrue(script.setExecutable(true));

        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());
        ctx.setPrivileged(true);

        Wrapper cgi = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        cgi.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        // Run the script via the shell so it does not need to be executed directly
        cgi.addInitParameter("executable", "/bin/sh");
        cgi.addInitParameter("passShellEnvironment", "true");
        ctx.addServletMappingDecoded("/cgi/*", "cgi");

        tomcat.start();

        Client client = new Client(getPort());
        client.setRequest(request);
        client.setRequestPause(0);
        // A CGI process waiting for stdin to be closed triggers a read timeout
        client.connect(SO_TIMEOUT, SO_TIMEOUT);
        try {
            client.processRequest();
        } finally {
            client.disconnect();
        }

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        Assert.assertEquals(expectedBody, client.getResponseBody());
    }


    private static final class Client extends SimpleHttpClient {

        Client(int port) {
            setPort(port);
        }

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }
}
