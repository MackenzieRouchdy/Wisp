// Bounded resource probes. Run only through the configured sandbox.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "pids")) {
        pid_t children[64];
        int count = 0, limited = 0;
        for (; count < 64; count++) {
            pid_t pid = fork();
            if (pid < 0) { limited = errno == EAGAIN; break; }
            if (pid == 0) { sleep(5); _exit(0); }
            children[count] = pid;
        }
        for (int i = 0; i < count; i++) kill(children[i], SIGKILL);
        for (int i = 0; i < count; i++) waitpid(children[i], NULL, 0);
        printf("pid_limit_reached=%d\n", limited);
        return limited ? 0 : 1;
    }
    if (!strcmp(argv[1], "memory")) {
        const size_t size = 128UL * 1024 * 1024;
        volatile unsigned char *p = malloc(size);
        if (!p) return 3;
        for (size_t i = 0; i < size; i += 4096) p[i] = 1;
        free((void *)p);
        return 4; // The configured 32 MiB cgroup should kill us first.
    }
    if (!strcmp(argv[1], "tree") || !strcmp(argv[1], "orphans")) {
        errno = 0;
        if (prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) != -1 || errno != EPERM) return 7;
        for (int i = 0; i < 4; i++) {
            pid_t child = fork();
            if (child < 0) return 5;
            if (child == 0) {
                setsid();
                signal(SIGTERM, SIG_IGN);
                signal(SIGINT, SIG_IGN);
                signal(SIGHUP, SIG_IGN);
                sleep(20);
                _exit(0);
            }
        }
        puts("tree-ready");
        fflush(stdout);
        if (!strcmp(argv[1], "orphans")) return 0;
        sleep(20);
        return 6;
    }
    if (!strcmp(argv[1], "cpu")) {
        volatile unsigned long value = 0;
        for (;;) value++;
    }
    if (!strcmp(argv[1], "disk")) {
        int fd = open("/workspace/disk-fill", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return 3;
        unsigned char buf[65536];
        memset(buf, 0x5a, sizeof(buf));
        size_t total = 0;
        int limited = 0;
        while (total < 8UL * 1024 * 1024) {
            ssize_t n = write(fd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR) continue;
                limited = (errno == ENOSPC);
                break;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        close(fd);
        printf("disk_limit_reached=%d bytes_written=%zu\n", limited, total);
        return (limited && total > 0 && total <= 2UL * 1024 * 1024) ? 0 : 1;
    }
    if (!strcmp(argv[1], "inodes")) {
        if (mkdir("/workspace/inode-dir", 0700) != 0) return 3;
        int created = 0, limited = 0;
        char path[64];
        for (; created < 128; created++) {
            snprintf(path, sizeof(path), "/workspace/inode-dir/f-%d", created);
            int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) {
                limited = (errno == ENOSPC);
                break;
            }
            close(fd);
        }
        printf("inode_limit_reached=%d files_created=%d\n", limited, created);
        return (limited && created > 0 && created < 128) ? 0 : 1;
    }
    return 2;
}
