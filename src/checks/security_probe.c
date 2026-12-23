#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQUIRE(condition) do { if (!(condition)) { \
    fprintf(stderr, "security probe line %d failed: %s (errno=%d)\n", __LINE__, #condition, errno); return 1; \
} } while (0)
#define DENIED(call) do { errno = 0; long result = (call); REQUIRE(result == -1 && errno == EPERM); } while (0)
#define PATH_DENIED(call) do { errno = 0; long result = (call); REQUIRE(result == -1 && (errno == EACCES || errno == EXDEV)); } while (0)

static int state(void) {
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2] = {{0}};
    REQUIRE(syscall(SYS_capget, &header, data) == 0);
    for (int i = 0; i < 2; i++) REQUIRE(!data[i].effective && !data[i].permitted && !data[i].inheritable);
    REQUIRE(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    REQUIRE(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2);
    int parent_death_signal = 0;
    REQUIRE(prctl(PR_GET_PDEATHSIG, &parent_death_signal, 0, 0, 0) == 0);
    // Wisp's own init is PID 1 and holds the parent-death signal; the workload never is.
    REQUIRE(getpid() != 1);
    DENIED(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0));
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        REQUIRE(prctl(PR_CAPBSET_READ, cap, 0, 0, 0) == 0);
        REQUIRE(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0) == 0);
    }
    errno = 0;
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == -1 && errno == EINVAL);
    DENIED(prctl(PR_SET_SECUREBITS, 0, 0, 0, 0));
    DENIED(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_SYS_ADMIN, 0, 0));
    data[0].effective = data[0].permitted = 1U << CAP_SYS_ADMIN;
    DENIED(syscall(SYS_capset, &header, data));
    return 0;
}
static void *thread_body(void *value) { return value; }
static void *thread_exec(void *value) {
    execl("/bin/resource-probe", "resource-probe", "tree", NULL);
    return value;
}
int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "hostpaths")) {
        REQUIRE(argv[2][0] == '/');
        char path[4096];
        errno = 0;
        REQUIRE(open(argv[2], O_RDONLY) == -1 && errno == ENOENT);
        snprintf(path, sizeof(path), "/workspace/../../%s", argv[2] + 1);
        errno = 0;
        REQUIRE(open(path, O_RDONLY) == -1 && errno == ENOENT);
        REQUIRE(symlink(argv[2], "/workspace/host-link") == 0);
        errno = 0;
        REQUIRE(open("/workspace/host-link", O_RDONLY) == -1 && errno == ENOENT);
        snprintf(path, sizeof(path), "/proc/self/root%s", argv[2]);
        errno = 0;
        REQUIRE(open(path, O_RDONLY) == -1 && errno == ENOENT);
        snprintf(path, sizeof(path), "/proc/1/root%s", argv[2]);
        errno = 0;
        REQUIRE(open(path, O_RDONLY) == -1 && (errno == ENOENT || errno == EACCES));
        snprintf(path, sizeof(path), "/proc/%s/environ", argv[3]);
        errno = 0;
        REQUIRE(open(path, O_RDONLY) == -1 && errno == ENOENT);
        return 0;
    }
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "state")) return state();
    if (!strcmp(argv[1], "pid1")) {
        // PID 1 is a fork of the host supervisor: none of its inherited state
        // (environment, argv, stdio, executable) may be reachable.
        char buf[4096];
        errno = 0;
        REQUIRE(open("/proc/1/environ", O_RDONLY) == -1 && errno == EACCES);
        errno = 0;
        REQUIRE(open("/proc/1/fd/1", O_WRONLY) == -1 && errno == EACCES);
        errno = 0;
        REQUIRE(open("/proc/1/fd/0", O_RDONLY) == -1 && errno == EACCES);
        errno = 0;
        REQUIRE(readlink("/proc/1/exe", buf, sizeof(buf)) == -1 && errno == EACCES);
        errno = 0;
        REQUIRE(chmod("/proc/1/exe", 0700) == -1 && errno == EACCES);
        int fd = open("/proc/1/cmdline", O_RDONLY);
        REQUIRE(fd >= 0);
        ssize_t n = read(fd, buf, sizeof(buf));
        REQUIRE(n >= 0);
        for (ssize_t i = 0; i < n; i++) REQUIRE(buf[i] == 0);
        close(fd);
        return 0;
    }
    if (!strcmp(argv[1], "threadexec")) {
        // Exec from a non-leader thread drops this task's parent-death signal;
        // containment must not depend on it.
        pthread_t thread;
        REQUIRE(pthread_create(&thread, NULL, thread_exec, NULL) == 0);
        pthread_join(thread, NULL);
        return 2;
    }
    if (!strcmp(argv[1], "setuid-exec")) {
        execl("/bin/setuid-probe", "setuid-probe", "state", NULL);
        return 2;
    }
    if (!strcmp(argv[1], "inherit")) {
        pid_t child = fork();
        REQUIRE(child >= 0);
        if (!child) {
            execl("/bin/security-probe", "security-probe", "state", NULL);
            _exit(2);
        }
        int status;
        REQUIRE(waitpid(child, &status, 0) == child);
        REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        pthread_t thread;
        void *value;
        REQUIRE(pthread_create(&thread, NULL, thread_body, (void *)42) == 0);
        REQUIRE(pthread_join(thread, &value) == 0 && value == (void *)42);
        return 0;
    }
    if (!strcmp(argv[1], "syscalls")) {
        DENIED(syscall(SYS_unshare, 0)); // harmless and normally succeeds
        DENIED(syscall(SYS_unshare, CLONE_NEWUSER));
        DENIED(syscall(SYS_ptrace, -1L, 0L, 0L, 0L));
        DENIED(syscall(SYS_mount, "none", "/missing", "tmpfs", 0L, NULL));
        DENIED(syscall(SYS_bpf, -1L, NULL, 0L));
        DENIED(syscall(SYS_userfaultfd, -1L));
        DENIED(syscall(SYS_io_uring_setup, 0L, NULL));
        errno = 0;
        REQUIRE(syscall(SYS_clone3, NULL, 0L) == -1 && errno == ENOSYS);
        errno = 0;
        long result = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0L, 0L, 0L, 0L);
        if (result == 0) _exit(1);
        if (result > 0) { kill(result, SIGKILL); waitpid(result, NULL, 0); }
        REQUIRE(result == -1 && errno == EPERM);
        return 0;
    }
    if (!strcmp(argv[1], "files")) {
        int fd = open("/workspace/allowed", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        REQUIRE(fd >= 0 && write(fd, "hello", 5) == 5 && close(fd) == 0);
        REQUIRE(truncate("/workspace/allowed", 1) == 0);
        REQUIRE(rename("/workspace/allowed", "/workspace/renamed") == 0);
        PATH_DENIED(open("/etc/alpine-release", O_WRONLY | O_TRUNC));
        PATH_DENIED(truncate("/etc/alpine-release", 0));
        PATH_DENIED(open("/etc/forbidden", O_WRONLY | O_CREAT, 0600));
        PATH_DENIED(unlink("/etc/alpine-release"));
        REQUIRE(symlink("/etc/alpine-release", "/workspace/link") == 0);
        PATH_DENIED(open("/workspace/link", O_WRONLY));
        REQUIRE(chdir("/workspace") == 0);
        PATH_DENIED(open("../etc/alpine-release", O_WRONLY));
        PATH_DENIED(rename("/workspace/renamed", "/etc/forbidden"));
        REQUIRE(link("/workspace/renamed", "/workspace/hardlink") == 0);
        REQUIRE(unlink("/workspace/renamed") == 0);
        return 0;
    }
    if (!strcmp(argv[1], "fds")) {
        for (int fd = 3; fd < 1024; fd++) {
            errno = 0;
            REQUIRE(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
        }
        REQUIRE(getenv("SANDBOX_HOST_SECRET_TEST") == NULL);
        return 0;
    }
    return 2;
}
