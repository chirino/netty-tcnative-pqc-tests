package io.github.chirino.pqcpoc;

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.OpenSsl;
import io.netty.handler.ssl.ReferenceCountedOpenSslEngine;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import io.netty.internal.tcnative.SSL;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLSession;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public class TcnativeSslTest {

    private static final Logger LOG = Logger.getLogger(TcnativeSslTest.class.getName());

    @Test
    void hybridPqcTlsConnection() throws Exception {
        Assumptions.assumeTrue(OpenSsl.isAvailable(), () ->
                "netty-tcnative OpenSSL is not available: " + OpenSsl.unavailabilityCause());

        long opensslVersion = SSL.version();
        LOG.info(String.format("OpenSSL version: 0x%08X", opensslVersion));
        Assumptions.assumeTrue(opensslVersion >= 0x30200000L,
                () -> String.format("Hybrid PQC groups require OpenSSL >= 3.2.0 (found 0x%08X)", opensslVersion));

        SelfSignedCertificate ssc = selfSigned();

        // Build server context with TLS 1.3 minimum
        SslContext serverCtx = SslContextBuilder
                .forServer(ssc.certificate(), ssc.privateKey())
                .sslProvider(SslProvider.OPENSSL)
                .protocols("TLSv1.3")
                .build();

        // Build client context with TLS 1.3 minimum
        SslContext clientCtx = SslContextBuilder
                .forClient()
                .trustManager(InsecureTrustManagerFactory.INSTANCE)
                .sslProvider(SslProvider.OPENSSL)
                .protocols("TLSv1.3")
                .build();

        // Configure hybrid PQC groups on contexts using direct access to native pointers

        try (ServerSocket serverSocket = new ServerSocket(0)) {
            int port = serverSocket.getLocalPort();

            CountDownLatch serverReady = new CountDownLatch(1);
            CountDownLatch serverDone = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket socket = serverSocket.accept()) {
                    serverReady.countDown();
                    SSLEngine engine = serverCtx.newEngine(ByteBufAllocator.DEFAULT);
                    engine.setUseClientMode(false);

                    // Configure hybrid groups on the SSL instance as well
                    configureHybridGroupsOnEngine(engine);

                    try (BlockingTlsChannel tls = new BlockingTlsChannel(socket, engine)) {
                        tls.handshake();

                        // Log connection details after handshake
                        logConnectionDetails("Server", engine);

                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                } finally {
                    serverDone.countDown();
                }
            }, "hybrid-pqc-tls-server");

            serverThread.start();

            // Ensure the server thread has reached accept (best-effort)
            serverReady.await(100, TimeUnit.MILLISECONDS);

            try (Socket clientSocket = new Socket("127.0.0.1", port)) {
                SSLEngine clientEngine = clientCtx.newEngine(ByteBufAllocator.DEFAULT);
                clientEngine.setUseClientMode(true);

                // Configure hybrid groups on the SSL instance as well
                configureHybridGroupsOnEngine(clientEngine);

                try (BlockingTlsChannel client = new BlockingTlsChannel(clientSocket, clientEngine)) {
                    client.handshake();

                    // Log connection details after handshake
                    logConnectionDetails("Client", clientEngine);
                }
            }

            Assertions.assertTrue(serverDone.await(5, TimeUnit.SECONDS), "Server did not finish in time");
        }
    }

    @Test
    void opensslCliHybridConnection() throws Exception {
        Assumptions.assumeTrue(OpenSsl.isAvailable(), () ->
                "netty-tcnative OpenSSL is not available: " + OpenSsl.unavailabilityCause());

        long opensslVersion = SSL.version();
        Assumptions.assumeTrue(opensslVersion >= 0x30200000L,
                () -> String.format("Hybrid PQC groups require OpenSSL >= 3.2.0 (found 0x%08X)", opensslVersion));

        SelfSignedCertificate ssc = selfSigned();

        SslContext serverCtx = SslContextBuilder
                .forServer(ssc.certificate(), ssc.privateKey())
                .sslProvider(SslProvider.OPENSSL)
                .protocols("TLSv1.3")
                .build();

        try (ServerSocket serverSocket = new ServerSocket(0)) {
            int port = serverSocket.getLocalPort();

            CountDownLatch serverReady = new CountDownLatch(1);
            CountDownLatch handshakeDone = new CountDownLatch(1);
            CountDownLatch serverDone = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket socket = serverSocket.accept()) {
                    serverReady.countDown();
                    SSLEngine engine = serverCtx.newEngine(ByteBufAllocator.DEFAULT);
                    engine.setUseClientMode(false);
                    configureHybridGroupsOnEngine(engine);

                    try (BlockingTlsChannel tls = new BlockingTlsChannel(socket, engine)) {
                        tls.handshake();
                        handshakeDone.countDown();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                } finally {
                    serverDone.countDown();
                }
            }, "openssl-cli-hybrid-server");

            serverThread.start();

            serverReady.await(1, TimeUnit.SECONDS);

            ProcessBuilder processBuilder = new ProcessBuilder(
                    "openssl",
                    "s_client",
                    "-connect",
                    "127.0.0.1:" + port,
                    "-tls1_3",
                    "-groups",
                    "X25519MLKEM768",
                    "-brief",
                    "-CAfile",
                    ssc.certificate().getAbsolutePath());
            processBuilder.redirectErrorStream(true);

            Process process = processBuilder.start();
            try {
                process.getOutputStream().close();

                Assertions.assertTrue(handshakeDone.await(5, TimeUnit.SECONDS), "Server handshake did not complete in time");

                boolean exited = process.waitFor(5, TimeUnit.SECONDS);
                if (!exited) {
                    process.destroyForcibly();
                    process.waitFor(1, TimeUnit.SECONDS);
                }

                String output = readProcessOutput(process);
                LOG.info("openssl s_client output:\n" + output);

                Assertions.assertEquals(0, process.exitValue(), "openssl s_client exited with an error: " + output);

                boolean hybridGroupReported = output.lines()
                        .anyMatch(line -> line.contains("Negotiated TLS1.3 group:") && line.contains("X25519MLKEM768"));
                Assertions.assertTrue(hybridGroupReported,
                        "Expected openssl output to report hybrid group X25519MLKEM768:\n" + output);
            } finally {
                if (process.isAlive()) {
                    process.destroyForcibly();
                    try {
                        process.waitFor(1, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }

            Assertions.assertTrue(serverDone.await(5, TimeUnit.SECONDS), "Server thread did not finish in time");
        }
    }

    private static SelfSignedCertificate selfSigned() throws CertificateException{
        return new SelfSignedCertificate();
    }

    /**
     * Configure hybrid PQC groups on an SSLEngine instance using reflection to access Netty's internal native pointer.
     */
    private static void configureHybridGroupsOnEngine(SSLEngine engine) {
        if (engine instanceof ReferenceCountedOpenSslEngine) {
            long sslPtr = ((ReferenceCountedOpenSslEngine) engine).sslPointer();
            if (sslPtr == 0) {
                LOG.warning("ReferenceCountedOpenSslEngine returned null SSL pointer; skipping engine-level configuration");
                return;
            }
            boolean success = SSL.setCurvesList(sslPtr, "X25519MLKEM768");
            if (!success) {
                LOG.warning("Failed to set hybrid PQC groups on SSL instance");
            } else {
                LOG.info("Configured hybrid PQC groups (X25519MLKEM768) on SSL instance");
            }
        } else {
            LOG.warning("SSLEngine is not backed by ReferenceCountedOpenSslEngine; skipping engine-level configuration");
        }
    }

    /**
     * Log detailed TLS connection information including negotiated group, cipher, protocol version, etc.
     */
    private static void logConnectionDetails(String role, SSLEngine engine) {
        try {
            SSLSession session = engine.getSession();
            LOG.info("=== " + role + " TLS Connection Details ===");
            LOG.info("Protocol: " + session.getProtocol());
            LOG.info("Cipher Suite: " + session.getCipherSuite());
            LOG.info("Peer Host: " + session.getPeerHost());
            LOG.info("Peer Port: " + session.getPeerPort());
            LOG.info("Application Buffer Size: " + session.getApplicationBufferSize());
            LOG.info("Packet Buffer Size: " + session.getPacketBufferSize());

            if (engine instanceof ReferenceCountedOpenSslEngine) {
                long sslPtr = ((ReferenceCountedOpenSslEngine) engine).sslPointer();
                if (sslPtr == 0) {
                    LOG.warning("ReferenceCountedOpenSslEngine returned null SSL pointer; native details unavailable");
                    return;
                }
                
                // String groupName = SSL.getGroupName(sslPtr);
                // if (groupName != null) {
                //     LOG.info("Negotiated Group: " + groupName);
                //     if (groupName.contains("MLKEM") || groupName.contains("ML-KEM")) {
                //         LOG.info("*** HYBRID PQC CONNECTION ESTABLISHED ***");
                //     } else {
                //         LOG.info("Classical (non-PQC) group negotiated");
                //     }
                // } else {
                //     LOG.info("Negotiated Group: (not available - may require OpenSSL 3.2+)");
                // }

                String cipher = SSL.getCipherForSSL(sslPtr);
                if (cipher != null) {
                    LOG.info("Native Cipher: " + cipher);
                }

                String version = SSL.getVersion(sslPtr);
                if (version != null) {
                    LOG.info("Native TLS Version: " + version);
                }
            } else {
                LOG.warning("SSLEngine is not backed by ReferenceCountedOpenSslEngine; native details unavailable");
            }
            LOG.info("=========================================");
        } catch (Exception e) {
            LOG.warning("Failed to log connection details: " + e.getMessage());
            e.printStackTrace();
        }
    }



    private static String readProcessOutput(Process process) throws IOException {
        try (InputStream inputStream = process.getInputStream()) {
            return new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /**
     * Minimal blocking I/O TLS channel driven by SSLEngine produced by netty-tcnative SslContext.
     */
    static final class BlockingTlsChannel implements AutoCloseable {
        private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

        private final Socket socket;
        private final SSLEngine engine;
        private final InputStream in;
        private final OutputStream out;

        private ByteBuffer myNetData;
        private ByteBuffer peerAppData;
        private ByteBuffer peerNetData;

        BlockingTlsChannel(Socket socket, SSLEngine engine) throws IOException {
            this.socket = socket;
            this.engine = engine;
            this.in = socket.getInputStream();
            this.out = socket.getOutputStream();

            SSLSession session = engine.getSession();
            int app = session.getApplicationBufferSize();
            int pkt = session.getPacketBufferSize();

            this.myNetData = ByteBuffer.allocate(pkt);
            this.peerAppData = ByteBuffer.allocate(app);
            this.peerNetData = ByteBuffer.allocate(pkt);
            this.peerNetData.flip(); // start with zero readable bytes
        }

        void handshake() throws Exception {
            engine.beginHandshake();
            SSLEngineResult.HandshakeStatus hs = engine.getHandshakeStatus();

            while (true) {
                switch (hs) {
                    case NEED_WRAP: {
                        myNetData.clear();
                        SSLEngineResult res = engine.wrap(EMPTY, myNetData);
                        switch (res.getStatus()) {
                            case OK:
                                flush(myNetData);
                                break;
                            case BUFFER_OVERFLOW:
                                myNetData = growBufferForWrite(myNetData, engine.getSession().getPacketBufferSize());
                                break;
                            case CLOSED:
                                flush(myNetData);
                                return;
                            default:
                                throw new IOException("Unexpected wrap status: " + res.getStatus());
                        }
                        hs = res.getHandshakeStatus();
                        break;
                    }
                    case NEED_UNWRAP: {
                        if (!peerNetData.hasRemaining()) {
                            if (readFromSocket() < 0) {
                                throw new IOException("Channel closed during handshake");
                            }
                        }
                        peerAppData.clear();
                        SSLEngineResult res = engine.unwrap(peerNetData, peerAppData);
                        switch (res.getStatus()) {
                            case OK:
                                break;
                            case BUFFER_UNDERFLOW:
                                if (peerNetData.limit() == peerNetData.capacity()) {
                                    peerNetData = growBufferForRead(peerNetData, engine.getSession().getPacketBufferSize());
                                }
                                if (readFromSocket() < 0) {
                                    throw new IOException("Channel closed during handshake (underflow)");
                                }
                                break;
                            case BUFFER_OVERFLOW:
                                peerAppData = growBufferForWrite(peerAppData, engine.getSession().getApplicationBufferSize());
                                break;
                            case CLOSED:
                                return;
                            default:
                                throw new IOException("Unexpected unwrap status: " + res.getStatus());
                        }
                        hs = res.getHandshakeStatus();
                        break;
                    }
                    case NEED_TASK: {
                        Runnable task;
                        while ((task = engine.getDelegatedTask()) != null) {
                            task.run();
                        }
                        hs = engine.getHandshakeStatus();
                        break;
                    }
                    case FINISHED:
                    case NOT_HANDSHAKING:
                        return;
                    default:
                        throw new IllegalStateException("Unhandled handshake status: " + hs);
                }
            }
        }


        private void flush(ByteBuffer netData) throws IOException {
            netData.flip();
            while (netData.hasRemaining()) {
                int remaining = netData.remaining();
                byte[] chunk = new byte[remaining];
                netData.get(chunk);
                out.write(chunk);
            }
            out.flush();
            netData.clear();
        }

        private int readFromSocket() throws IOException {
            peerNetData.compact();
            byte[] buf = new byte[peerNetData.remaining()];
            int read = in.read(buf);
            if (read > 0) {
                peerNetData.put(buf, 0, read);
            }
            peerNetData.flip();
            return read;
        }

        private static ByteBuffer growBufferForWrite(ByteBuffer buffer, int minCapacity) {
            int newCapacity = Math.max(minCapacity, buffer.capacity() * 2);
            ByteBuffer bigger = ByteBuffer.allocate(newCapacity);
            buffer.flip();
            bigger.put(buffer); // keep written bytes and continue writing
            return bigger;
        }

        private static ByteBuffer growBufferForRead(ByteBuffer buffer, int minCapacity) {
            int newCapacity = Math.max(minCapacity, buffer.capacity() * 2);
            ByteBuffer bigger = ByteBuffer.allocate(newCapacity);
            buffer.flip();
            bigger.put(buffer);
            bigger.flip(); // return in read mode preserving unread data
            return bigger;
        }

        @Override
        public void close() throws Exception {
            try {
                engine.closeOutbound();
                while (!engine.isOutboundDone()) {
                    myNetData.clear();
                    SSLEngineResult res = engine.wrap(EMPTY, myNetData);
                    switch (res.getStatus()) {
                        case OK:
                        case CLOSED:
                            if (myNetData.position() > 0) {
                                flush(myNetData);
                            }
                            break;
                        case BUFFER_OVERFLOW:
                            myNetData = growBufferForWrite(myNetData, engine.getSession().getPacketBufferSize());
                            break;
                        default:
                            throw new IOException("Unexpected status during close: " + res.getStatus());
                    }
                }
            } finally {
                try {
                    socket.close();
                } catch (IOException ignore) {
                }
            }
        }
    }
}


