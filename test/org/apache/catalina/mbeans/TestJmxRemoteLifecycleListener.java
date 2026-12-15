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
package org.apache.catalina.mbeans;

import java.net.ServerSocket;
import java.rmi.Remote;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.util.Arrays;

import javax.management.remote.JMXConnector;
import javax.management.remote.JMXConnectorFactory;
import javax.management.remote.JMXServiceURL;
import javax.management.remote.rmi.RMIServer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * CVE-2019-12418. The RMI registry created by the listener must only expose
 * the JMX connector server and must not allow a (local) client to replace,
 * remove or add bindings. Otherwise a local attacker can bind their own object
 * as "jmxrmi" and capture the credentials of JMX clients (man-in-the-middle).
 */
public class TestJmxRemoteLifecycleListener extends TomcatBaseTest {

    private static final String JMX_NAME = "jmxrmi";

    @Test
    public void testRegistryCannotBeModified() throws Exception {
        String rmiHostnameProperty = System.getProperty("java.rmi.server.hostname");
        try {
            doTestRegistryCannotBeModified();
        } finally {
            if (rmiHostnameProperty == null) {
                System.clearProperty("java.rmi.server.hostname");
            } else {
                System.setProperty("java.rmi.server.hostname", rmiHostnameProperty);
            }
        }
    }


    private void doTestRegistryCannotBeModified() throws Exception {
        int registryPort = getFreePort();

        JmxRemoteLifecycleListener listener = new JmxRemoteLifecycleListener();
        listener.setRmiBindAddress("localhost");
        listener.setRmiRegistryPortPlatform(registryPort);
        // Any free port
        listener.setRmiServerPortPlatform(0);
        listener.setRmiRegistrySSL(false);
        listener.setRmiServerSSL(false);
        listener.setAuthenticate(false);

        Tomcat tomcat = getTomcatInstance();
        tomcat.getServer().addLifecycleListener(listener);
        tomcat.start();

        Assert.assertNotNull("JMX connector server was not started", listener.csPlatform);

        Registry registry = LocateRegistry.getRegistry("localhost", registryPort);

        // The JMX connector server is exposed by the registry
        Remote original = registry.lookup(JMX_NAME);
        Assert.assertTrue(String.valueOf(original), original instanceof RMIServer);
        Assert.assertEquals(Arrays.asList(JMX_NAME), Arrays.asList(registry.list()));

        // Local attacker tries to replace the JMX connector server
        registry.rebind(JMX_NAME, registry);
        Remote afterRebind = registry.lookup(JMX_NAME);
        Assert.assertTrue(String.valueOf(afterRebind), afterRebind instanceof RMIServer);
        Assert.assertEquals(original, afterRebind);

        // Local attacker tries to remove the JMX connector server and then
        // bind something else in its place
        registry.unbind(JMX_NAME);
        registry.bind(JMX_NAME, registry);
        Remote afterUnbind = registry.lookup(JMX_NAME);
        Assert.assertTrue(String.valueOf(afterUnbind), afterUnbind instanceof RMIServer);
        Assert.assertEquals(original, afterUnbind);

        // Local attacker tries to add a new binding
        registry.bind("attacker", registry);
        Assert.assertNull(registry.lookup("attacker"));
        Assert.assertEquals(Arrays.asList(JMX_NAME), Arrays.asList(registry.list()));

        // The JMX connector server is still usable via the registry
        JMXServiceURL url = new JMXServiceURL(
                "service:jmx:rmi:///jndi/rmi://localhost:" + registryPort + "/" + JMX_NAME);
        JMXConnector connector = JMXConnectorFactory.connect(url);
        try {
            Assert.assertTrue(connector.getMBeanServerConnection().getMBeanCount().intValue() > 0);
        } finally {
            connector.close();
        }
    }


    private static int getFreePort() throws Exception {
        try (ServerSocket serverSocket = new ServerSocket(0)) {
            return serverSocket.getLocalPort();
        }
    }
}
