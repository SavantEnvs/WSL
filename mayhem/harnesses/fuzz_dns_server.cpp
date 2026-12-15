// Fuzzes init's DNS tunneling server (src/linux/init/DnsServer.cpp) the way init runs it
// (src/linux/init/GnsEngine / main.cpp): DnsServer::Start() binds a UDP and a TCP socket and runs
// ServerLoop() on its own thread; every request a Linux DNS client sends is handed to the tunneling
// callback, and the host's answer comes back through DnsServer::HandleDnsResponse(). That reaches
// the TCP length-prefixed request reassembly (HandleNewTcpData, m_currentRequestOffset), connection
// tracking (HandleNewTcpConnection), the UDP request path (HandleUdpDnsRequest, request ids and
// expirations) and both response paths.
//
// Input: byte 0 bit 0 picks the transport.
//   0 (TCP): the rest is the byte stream one DNS-over-TCP client sends on one connection.
//   1 (UDP): the rest is a list of datagrams, each `length[2, big endian] payload[length]`.
// The tunneling callback answers each request with the request bytes, under the identifier the
// server gave it (as the host does: it echoes the identifier back with the response).
//
// Environment: the server binds port 53 (c_dnsServerPort), which needs privilege the fuzzing user
// may not have, and a fixed port would make inputs collide. So this file interposes libc's bind():
// an AF_INET bind to port 53 is bound to port 0 instead (an ephemeral loopback port) and the
// chosen port is recorded for the client. No upstream code is replaced; every other bind() is
// passed through unchanged.
#include "common.h"
#include <arpa/inet.h>
#include <poll.h>
#include <sys/syscall.h>
#include <condition_variable>
#include <mutex>
#include "DnsServer.h"

namespace {

// Ports the server's sockets were bound to for the current input (0 = not bound).
std::atomic<uint16_t> g_tcpPort{0};
std::atomic<uint16_t> g_udpPort{0};

// Requests the server has tunneled so far for the current input.
std::mutex g_requestLock;
std::condition_variable g_requestSeen;
size_t g_requests = 0;

void WaitForRequests(size_t count)
{
    std::unique_lock<std::mutex> lock{g_requestLock};
    g_requestSeen.wait(lock, [&] { return g_requests >= count; });
}

void RunTcp(const uint8_t* data, size_t size)
{
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (client < 0)
    {
        return;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(g_tcpPort.load());
    if (connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0)
    {
        // Send the stream, then half-close; read responses until the server closes the connection
        // (it does when it reads end-of-stream or fails a read). Reads and writes are interleaved so
        // neither side blocks on a full socket buffer.
        size_t written = 0;
        std::vector<char> buffer(65536);
        if (size == 0)
        {
            shutdown(client, SHUT_WR);
        }
        for (;;)
        {
            pollfd pfd{client, static_cast<short>(POLLIN | (written < size ? POLLOUT : 0)), 0};
            if (poll(&pfd, 1, -1) < 0)
            {
                break;
            }
            if (pfd.revents & POLLIN)
            {
                ssize_t n = read(client, buffer.data(), buffer.size());
                if (n <= 0)
                {
                    break;
                }
            }
            if (written < size && (pfd.revents & POLLOUT))
            {
                ssize_t n = send(client, data + written, size - written, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0)
                {
                    written += n;
                }
                if (n < 0 && errno != EAGAIN)
                {
                    written = size;
                }
                if (written == size)
                {
                    shutdown(client, SHUT_WR);
                }
            }
            if (pfd.revents & (POLLHUP | POLLERR) && !(pfd.revents & POLLIN))
            {
                break;
            }
        }
    }

    close(client);
}

void RunUdp(const uint8_t* data, size_t size)
{
    int client = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (client < 0)
    {
        return;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(g_udpPort.load());

    std::vector<char> buffer(65536);
    size_t expected = 0;
    while (size >= 2)
    {
        size_t length = (static_cast<size_t>(data[0]) << 8) | data[1];
        data += 2;
        size -= 2;
        length = std::min(length, size);

        ssize_t sent = sendto(client, data, length, MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        data += length;
        size -= length;

        // An empty datagram is dropped by the server without a callback; any other one is tunneled.
        // Wait for it before sending the next, so the server never sees a full socket buffer.
        if (sent > 0)
        {
            WaitForRequests(++expected);
        }

        // Drain the responses the callback sent back.
        while (recv(client, buffer.data(), buffer.size(), MSG_DONTWAIT) > 0)
        {
        }
    }

    close(client);
}

} // namespace

// libc bind() interposer; see the top of this file.
extern "C" int bind(int fd, const sockaddr* address, socklen_t length)
{
    sockaddr_in in{};
    if (address != nullptr && address->sa_family == AF_INET && length >= sizeof(in))
    {
        memcpy(&in, address, sizeof(in));
        if (ntohs(in.sin_port) == 53)
        {
            in.sin_port = 0;
            const int result = syscall(SYS_bind, fd, &in, sizeof(in));
            if (result == 0)
            {
                sockaddr_in bound{};
                socklen_t boundLength = sizeof(bound);
                int type = 0;
                socklen_t typeLength = sizeof(type);
                if (getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &boundLength) == 0 &&
                    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) == 0)
                {
                    (type == SOCK_STREAM ? g_tcpPort : g_udpPort) = ntohs(bound.sin_port);
                }
            }
            return result;
        }
    }

    return syscall(SYS_bind, fd, address, length);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }

    const bool udp = (data[0] & 1) != 0;
    data++;
    size--;

    g_tcpPort = 0;
    g_udpPort = 0;
    {
        std::lock_guard<std::mutex> lock{g_requestLock};
        g_requests = 0;
    }

    DnsServer* serverPointer = nullptr;
    DnsServer server([&serverPointer](const gsl::span<gsl::byte> request, const LX_GNS_DNS_CLIENT_IDENTIFIER& identifier) {
        std::vector<gsl::byte> response(request.begin(), request.end());
        serverPointer->HandleDnsResponse(gsl::make_span(response), identifier);
        {
            std::lock_guard<std::mutex> lock{g_requestLock};
            g_requests++;
        }
        g_requestSeen.notify_all();
    });
    serverPointer = &server;

    server.Start("127.0.0.1");
    if (udp ? g_udpPort != 0 : g_tcpPort != 0)
    {
        udp ? RunUdp(data, size) : RunTcp(data, size);
    }

    server.Stop();
    return 0;
}
