#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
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
static int tcp4(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port) };
    REQUIRE(inet_pton(AF_INET, ip, &address.sin_addr) == 1);
    REQUIRE(connect(fd, (void *)&address, sizeof(address)) == -1 && network_unreachable());
    close(fd);
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int port = atoi(argv[1]);
    REQUIRE(port > 0 && port <= 65535);
    char namespace[128];
    ssize_t n = readlink("/proc/self/ns/net", namespace, sizeof(namespace)-1);
    REQUIRE(n > 0);
    namespace[n] = 0;
    printf("namespace=%s\n", namespace);
    REQUIRE(tcp4("127.0.0.1", port) == 0); // Real host listener exists at this port.
    REQUIRE(tcp4("192.0.2.1", 443) == 0); // TEST-NET, no external service needed.
    REQUIRE(tcp4("10.0.0.1", 80) == 0);
    REQUIRE(tcp4("169.254.169.254", 80) == 0);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(fd >= 0);
    struct sockaddr_in dns = { .sin_family = AF_INET, .sin_port = htons(53) };
    REQUIRE(inet_pton(AF_INET, "192.0.2.53", &dns.sin_addr) == 1);
    const char query[] = { 0,1,1,0,0,1,0,0,0,0,0,0,1,'x',0,0,1,0,1 };
    REQUIRE(sendto(fd, query, sizeof(query), 0, (void *)&dns, sizeof(dns)) == -1 && network_unreachable());
    close(fd);
    REQUIRE(tcp4("192.0.2.53", 53) == 0);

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
    REQUIRE(strlen(argv[2]) + 1 < sizeof(address.sun_path));
    memcpy(address.sun_path + 1, argv[2], strlen(argv[2]));
    REQUIRE(connect(fd, (void *)&address, offsetof(struct sockaddr_un, sun_path) + 1 + strlen(argv[2])) == -1 && errno == ECONNREFUSED);
    close(fd);
    int pair[2];
    char value;
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    REQUIRE(write(pair[0], "x", 1) == 1 && read(pair[1], &value, 1) == 1 && value == 'x');
    close(pair[0]); close(pair[1]);
    puts("network_denied=1");
    return 0;
}
