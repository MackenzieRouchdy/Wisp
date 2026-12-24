#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#define REQUIRE(condition) do { if (!(condition)) { \
    fprintf(stderr, "network probe line %d failed: %s (errno=%d)\n", __LINE__, #condition, errno); return 1; \
} } while (0)

static int network_unreachable(void) {
    return errno == ENETUNREACH || errno == EHOSTUNREACH || errno == ENETDOWN || errno == EADDRNOTAVAIL;
}

static int tcp4_unreachable(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port) };
    REQUIRE(inet_pton(AF_INET, ip, &address.sin_addr) == 1);
    REQUIRE(connect(fd, (void *)&address, sizeof(address)) == -1 && network_unreachable());
    close(fd);
    return 0;
}

static int tcp4_refused(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port) };
    REQUIRE(inet_pton(AF_INET, ip, &address.sin_addr) == 1);
    REQUIRE(connect(fd, (void *)&address, sizeof(address)) == -1 && errno == ECONNREFUSED);
    close(fd);
    return 0;
}

static int connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (connect(fd, (void *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static ssize_t read_all_str(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) return -1;
        if (n == 0) break;
        total += (size_t)n;
    }
    buf[total] = 0;
    return (ssize_t)total;
}

static int parse_proxy_port_env(void) {
    const char *http = getenv("HTTP_PROXY");
    const char *https = getenv("HTTPS_PROXY");
    const char *all = getenv("ALL_PROXY");
    const char *http_l = getenv("http_proxy");
    const char *https_l = getenv("https_proxy");
    const char *all_l = getenv("all_proxy");
    const char *no_proxy = getenv("NO_PROXY");
    if (!http || !https || !all || !http_l || !https_l || !all_l || !no_proxy) return -1;
    if (strcmp(http, https) != 0 || strcmp(http, http_l) != 0 || strcmp(https, https_l) != 0) return -1;
    if (strcmp(all, all_l) != 0) return -1;
    const char *http_prefix = "http://127.0.0.1:";
    const char *socks_prefix = "socks5h://127.0.0.1:";
    if (strncmp(http, http_prefix, strlen(http_prefix)) != 0) return -1;
    if (strncmp(all, socks_prefix, strlen(socks_prefix)) != 0) return -1;
    int hp = atoi(http + strlen(http_prefix));
    int sp = atoi(all + strlen(socks_prefix));
    if (hp <= 0 || hp > 65535 || hp != sp) return -1;
    return hp;
}

static int check_common_isolation(const char *abstract_name) {
    char namespace[128];
    ssize_t n = readlink("/proc/self/ns/net", namespace, sizeof(namespace) - 1);
    REQUIRE(n > 0);
    namespace[n] = 0;
    printf("namespace=%s\n", namespace);

    REQUIRE(tcp4_unreachable("192.0.2.1", 443) == 0);
    REQUIRE(tcp4_unreachable("10.0.0.1", 80) == 0);
    REQUIRE(tcp4_unreachable("169.254.169.254", 80) == 0);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_in dns = { .sin_family = AF_INET, .sin_port = htons(53) };
    REQUIRE(inet_pton(AF_INET, "192.0.2.53", &dns.sin_addr) == 1);
    const char query[] = { 0,1,1,0,0,1,0,0,0,0,0,0,1,'x',0,0,1,0,1 };
    REQUIRE(sendto(fd, query, sizeof(query), 0, (void *)&dns, sizeof(dns)) == -1 && network_unreachable());
    close(fd);
    REQUIRE(tcp4_unreachable("192.0.2.53", 53) == 0);

    fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd >= 0) {
        struct sockaddr_in6 address = { .sin6_family = AF_INET6, .sin6_port = htons(443) };
        REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &address.sin6_addr) == 1);
        REQUIRE(connect(fd, (void *)&address, sizeof(address)) == -1 && network_unreachable());
        close(fd);
    } else REQUIRE(errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT);

    errno = 0;
    REQUIRE(socket(AF_INET, SOCK_RAW, IPPROTO_RAW) == -1 && errno == EPERM);
    errno = 0;
    REQUIRE(socket(40 /* AF_VSOCK */, SOCK_STREAM, 0) == -1 && errno == EPERM);
    errno = 0;
    REQUIRE(socket(17 /* AF_PACKET */, SOCK_RAW, 0) == -1 && errno == EPERM);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    REQUIRE(strlen(abstract_name) + 1 < sizeof(address.sun_path));
    memcpy(address.sun_path + 1, abstract_name, strlen(abstract_name));
    REQUIRE(connect(fd, (void *)&address, offsetof(struct sockaddr_un, sun_path) + 1 + strlen(abstract_name)) == -1 && errno == ECONNREFUSED);
    close(fd);

    int pair[2];
    char value;
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    REQUIRE(write(pair[0], "x", 1) == 1 && read(pair[1], &value, 1) == 1 && value == 'x');
    close(pair[0]); close(pair[1]);
    return 0;
}

static int run_http_expect_prefix(int proxy_port, const char *req, const char *expected_prefix, char *out, size_t cap) {
    int fd = connect_loopback(proxy_port);
    REQUIRE(fd >= 0);
    REQUIRE(write_all(fd, req, strlen(req)) == 0);
    REQUIRE(read_all_str(fd, out, cap) > 0);
    close(fd);
    REQUIRE(strncmp(out, expected_prefix, strlen(expected_prefix)) == 0);
    return 0;
}

static int run_socks5_domain(int proxy_port, const char *host, uint16_t port, uint8_t expected_rep, const char *payload) {
    int fd = connect_loopback(proxy_port);
    REQUIRE(fd >= 0);
    uint8_t greet[3] = { 0x05, 0x01, 0x00 };
    REQUIRE(write_all(fd, greet, sizeof(greet)) == 0);
    uint8_t greet_rep[2];
    REQUIRE(read_exact(fd, greet_rep, sizeof(greet_rep)) == 0);
    REQUIRE(greet_rep[0] == 0x05 && greet_rep[1] == 0x00);

    size_t hlen = strlen(host);
    REQUIRE(hlen > 0 && hlen < 256);
    uint8_t req[264];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = (uint8_t)hlen;
    memcpy(req + 5, host, hlen);
    req[5 + hlen] = (uint8_t)(port >> 8);
    req[6 + hlen] = (uint8_t)(port & 0xff);
    REQUIRE(write_all(fd, req, 7 + hlen) == 0);

    uint8_t rep[10];
    REQUIRE(read_exact(fd, rep, sizeof(rep)) == 0);
    REQUIRE(rep[0] == 0x05 && rep[1] == expected_rep);
    if (expected_rep == 0x00) {
        // Bound address must be zeroed so host IPs are never leaked.
        uint8_t zeros[6] = { 0 };
        REQUIRE(rep[3] == 0x01 && memcmp(rep + 4, zeros, 6) == 0);
        if (payload) {
            REQUIRE(write_all(fd, payload, strlen(payload)) == 0);
            REQUIRE(shutdown(fd, SHUT_WR) == 0);
            char echoed[128];
            REQUIRE(read_all_str(fd, echoed, sizeof(echoed)) == (ssize_t)strlen(payload));
            REQUIRE(strcmp(echoed, payload) == 0);
        }
    }
    close(fd);
    return 0;
}

static int run_socks5_ipv4(int proxy_port, const char *ip, uint16_t port, uint8_t expected_rep, const char *payload) {
    int fd = connect_loopback(proxy_port);
    REQUIRE(fd >= 0);
    uint8_t greet[3] = { 0x05, 0x01, 0x00 };
    REQUIRE(write_all(fd, greet, sizeof(greet)) == 0);
    uint8_t greet_rep[2];
    REQUIRE(read_exact(fd, greet_rep, sizeof(greet_rep)) == 0);
    REQUIRE(greet_rep[0] == 0x05 && greet_rep[1] == 0x00);

    uint8_t req[10] = { 0x05, 0x01, 0x00, 0x01 };
    REQUIRE(inet_pton(AF_INET, ip, req + 4) == 1);
    req[8] = (uint8_t)(port >> 8);
    req[9] = (uint8_t)(port & 0xff);
    REQUIRE(write_all(fd, req, sizeof(req)) == 0);

    uint8_t rep[10];
    REQUIRE(read_exact(fd, rep, sizeof(rep)) == 0);
    REQUIRE(rep[0] == 0x05 && rep[1] == expected_rep);
    if (expected_rep == 0x00 && payload) {
        REQUIRE(write_all(fd, payload, strlen(payload)) == 0);
        REQUIRE(shutdown(fd, SHUT_WR) == 0);
        char echoed[128];
        REQUIRE(read_all_str(fd, echoed, sizeof(echoed)) == (ssize_t)strlen(payload));
        REQUIRE(strcmp(echoed, payload) == 0);
    }
    close(fd);
    return 0;
}

static int run_proxy_mode(int http_port, int echo_port, int blocked_port, const char *abstract_name) {
    REQUIRE(check_common_isolation(abstract_name) == 0);
    // Isolated loopback must still refuse direct connections to host loopback listeners.
    REQUIRE(tcp4_refused("127.0.0.1", blocked_port) == 0);

    int proxy_port = parse_proxy_port_env();
    REQUIRE(proxy_port > 0);

    char req[512];
    char resp[1024];

    // 1. Plain HTTP GET to allowed host origin.
    snprintf(req, sizeof(req),
        "GET http://127.0.0.1:%d/probe HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n",
        http_port, http_port);
    REQUIRE(run_http_expect_prefix(proxy_port, req, "HTTP/1.1 200 OK", resp, sizeof(resp)) == 0);
    REQUIRE(strstr(resp, "wisp-proxy-http-ok") != NULL);

    // 2. Plain HTTP GET to disallowed host -> 403.
    REQUIRE(run_http_expect_prefix(proxy_port,
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "HTTP/1.1 403 Forbidden", resp, sizeof(resp)) == 0);

    // 3. HTTPS CONNECT tunnel to allowed echo server.
    int fd = connect_loopback(proxy_port);
    REQUIRE(fd >= 0);
    snprintf(req, sizeof(req),
        "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n",
        echo_port, echo_port);
    REQUIRE(write_all(fd, req, strlen(req)) == 0);
    const char *ok_hdr = "HTTP/1.1 200 Connection Established\r\n\r\n";
    char hdr[64];
    REQUIRE(read_exact(fd, hdr, strlen(ok_hdr)) == 0);
    REQUIRE(memcmp(hdr, ok_hdr, strlen(ok_hdr)) == 0);
    const char *payload = "https-connect-tunnel-ok";
    REQUIRE(write_all(fd, payload, strlen(payload)) == 0);
    REQUIRE(shutdown(fd, SHUT_WR) == 0);
    REQUIRE(read_all_str(fd, resp, sizeof(resp)) == (ssize_t)strlen(payload));
    REQUIRE(strcmp(resp, payload) == 0);
    close(fd);

    // 4. HTTPS CONNECT to disallowed port -> 403.
    snprintf(req, sizeof(req),
        "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n",
        blocked_port, blocked_port);
    REQUIRE(run_http_expect_prefix(proxy_port, req, "HTTP/1.1 403 Forbidden", resp, sizeof(resp)) == 0);

    // 5. SOCKS5 DOMAINNAME ("localhost") and IPV4 allowed + disallowed.
    REQUIRE(run_socks5_domain(proxy_port, "localhost", (uint16_t)echo_port, 0x00, "socks5-domain-ok") == 0);
    REQUIRE(run_socks5_ipv4(proxy_port, "127.0.0.1", (uint16_t)echo_port, 0x00, "socks5-ipv4-ok") == 0);
    REQUIRE(run_socks5_domain(proxy_port, "example.com", 443, 0x02, NULL) == 0);
    REQUIRE(run_socks5_ipv4(proxy_port, "127.0.0.1", (uint16_t)blocked_port, 0x02, NULL) == 0);

    puts("proxy_verified=1");
    return 0;
}

static int run_proxy_private_blocked_mode(int echo_port, const char *abstract_name) {
    REQUIRE(check_common_isolation(abstract_name) == 0);
    int proxy_port = parse_proxy_port_env();
    REQUIRE(proxy_port > 0);

    char req[256];
    char resp[512];
    snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echo_port, echo_port);
    REQUIRE(run_http_expect_prefix(proxy_port, req, "HTTP/1.1 403 Forbidden", resp, sizeof(resp)) == 0);

    snprintf(req, sizeof(req), "CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n", echo_port, echo_port);
    REQUIRE(run_http_expect_prefix(proxy_port, req, "HTTP/1.1 403 Forbidden", resp, sizeof(resp)) == 0);

    REQUIRE(run_http_expect_prefix(proxy_port,
        "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
        "HTTP/1.1 403 Forbidden", resp, sizeof(resp)) == 0);

    REQUIRE(run_socks5_domain(proxy_port, "localhost", (uint16_t)echo_port, 0x02, NULL) == 0);

    puts("private_blocked=1");
    return 0;
}

static int run_proxy_limits_mode(int echo_port) {
    int proxy_port = parse_proxy_port_env();
    REQUIRE(proxy_port > 0);
    // Connection 1: attempt to echo 64 bytes through a 16-byte limit.
    int fd = connect_loopback(proxy_port);
    REQUIRE(fd >= 0);
    char req[256];
    snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echo_port, echo_port);
    REQUIRE(write_all(fd, req, strlen(req)) == 0);
    const char *ok_hdr = "HTTP/1.1 200 Connection Established\r\n\r\n";
    char hdr[64];
    REQUIRE(read_exact(fd, hdr, strlen(ok_hdr)) == 0);
    REQUIRE(memcmp(hdr, ok_hdr, strlen(ok_hdr)) == 0);
    char big[64];
    memset(big, 'Z', sizeof(big));
    ssize_t wrote = write(fd, big, sizeof(big));
    (void)wrote;
    char echoed[128];
    ssize_t got = read_all_str(fd, echoed, sizeof(echoed));
    REQUIRE(got >= 0 && got <= 16);
    close(fd);

    // Connection 2 exceeds --max-net-conns 1 and must be closed without a response.
    int fd2 = connect_loopback(proxy_port);
    if (fd2 >= 0) {
        ssize_t wrote2 = write(fd2, req, strlen(req));
        (void)wrote2;
        ssize_t n = read_all_str(fd2, echoed, sizeof(echoed));
        REQUIRE(n == 0 || n == -1);
        close(fd2);
    }
    puts("proxy_limits_ok=1");
    return 0;
}

static int loopback_listener(int family, int type, struct sockaddr_storage *address, socklen_t *length) {
    int fd = socket(family, type, 0);
    if (fd < 0) return -1;
    memset(address, 0, sizeof(*address));
    address->ss_family = family;
    if (family == AF_INET) {
        *length = sizeof(struct sockaddr_in);
        ((struct sockaddr_in *)address)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        *length = sizeof(struct sockaddr_in6);
        ((struct sockaddr_in6 *)address)->sin6_addr = in6addr_loopback;
    }
    if (bind(fd, (void *)address, *length) != 0 || getsockname(fd, (void *)address, length) != 0) return -1;
    if (type == SOCK_STREAM && listen(fd, 1) != 0) return -1;
    return fd;
}

// --loopback on: programs in the sandbox reach each other, and nothing else.
static int run_loopback_mode(int host_port, const char *abstract_name) {
    REQUIRE(check_common_isolation(abstract_name) == 0);
    REQUIRE(tcp4_refused("127.0.0.1", host_port) == 0);
    const int families[] = { AF_INET, AF_INET6 }, types[] = { SOCK_STREAM, SOCK_DGRAM };
    for (int f = 0; f < 2; f++) for (int t = 0; t < 2; t++) {
        if (families[f] == AF_INET6 && access("/proc/net/if_inet6", F_OK) != 0) continue;
        struct sockaddr_storage address;
        socklen_t length;
        char value = 0;
        int server = loopback_listener(families[f], types[t], &address, &length);
        REQUIRE(server >= 0);
        int client = socket(families[f], types[t], 0);
        REQUIRE(client >= 0);
        REQUIRE(connect(client, (void *)&address, length) == 0);
        REQUIRE(write(client, "x", 1) == 1);
        int peer = types[t] == SOCK_STREAM ? accept(server, NULL, NULL) : server;
        REQUIRE(peer >= 0 && read(peer, &value, 1) == 1 && value == 'x');
        close(client); close(server);
        if (peer != server) close(peer);
    }
    puts("loopback_verified=1");
    return 0;
}

// --net proxy --loopback off: the proxy's port is the only one reachable.
static int run_proxy_only_mode(int http_port, int host_port) {
    int proxy_port = parse_proxy_port_env();
    REQUIRE(proxy_port > 0);
    char req[256], resp[1024];
    snprintf(req, sizeof(req), "GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", http_port, http_port);
    REQUIRE(run_http_expect_prefix(proxy_port, req, "HTTP/1.1 200 OK", resp, sizeof(resp)) == 0);
    REQUIRE(connect_loopback(host_port) == -1 && errno == EACCES);
    const int families[] = { AF_INET, AF_INET6 };
    for (int f = 0; f < 2; f++) {
        struct sockaddr_storage address;
        socklen_t length;
        REQUIRE(loopback_listener(families[f], SOCK_STREAM, &address, &length) == -1 && errno == EACCES);
        errno = 0;
        REQUIRE(socket(families[f], SOCK_DGRAM | SOCK_CLOEXEC, 0) == -1 && errno == EPERM);
        errno = 0;
        REQUIRE(socket(families[f], SOCK_STREAM, 262 /* IPPROTO_MPTCP */) == -1 && errno == EPERM);
    }
    int pair[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    close(pair[0]); close(pair[1]);
    puts("proxy_only_verified=1");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "loopback") == 0) {
        return run_loopback_mode(atoi(argv[2]), argv[3]);
    }
    if (argc == 4 && strcmp(argv[1], "proxy-only") == 0) {
        return run_proxy_only_mode(atoi(argv[2]), atoi(argv[3]));
    }
    if (argc == 6 && strcmp(argv[1], "proxy") == 0) {
        return run_proxy_mode(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), argv[5]);
    }
    if (argc == 4 && strcmp(argv[1], "proxy-private-blocked") == 0) {
        return run_proxy_private_blocked_mode(atoi(argv[2]), argv[3]);
    }
    if (argc == 3 && strcmp(argv[1], "proxy-limits") == 0) {
        return run_proxy_limits_mode(atoi(argv[2]));
    }
    if (argc != 3) return 2;
    int port = atoi(argv[1]);
    REQUIRE(port > 0 && port <= 65535);
    REQUIRE(check_common_isolation(argv[2]) == 0);
    REQUIRE(tcp4_unreachable("127.0.0.1", port) == 0);
    puts("network_denied=1");
    return 0;
}
