/*
 * A handler installed with SA_RESTART resumes the call it interrupted
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Linux restarts read, write and wait4 after an SA_RESTART handler returns,
 * and only a handler without the flag sees EINTR (signal(7)). A reader that
 * treats any error on its input as end of stream shuts down when a child's
 * SIGCHLD lands in its blocked read and the read reports EINTR instead.
 *
 * Syscalls exercised: read(63), wait4(260), rt_sigaction(134),
 *                     setitimer(103)
 */

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

static volatile sig_atomic_t fired;

static void on_signal(int signo)
{
    (void) signo;
    fired++;
}

static void install(int signo, int flags)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = flags;
    sigaction(signo, &sa, NULL);
}

/* A child that writes one byte to @fd after @delay_us, so a read started now
 * blocks until then.
 */
static pid_t spawn_late_writer(int fd, useconds_t delay_us)
{
    pid_t pid = fork();
    if (pid == 0) {
        usleep(delay_us);
        _exit(write(fd, "x", 1) == 1 ? 0 : 1);
    }
    return pid;
}

/* Block in read on a pipe with SIGALRM due at 100 ms and the byte at 300 ms. */
static ssize_t read_across_alarm(int *saved_errno)
{
    int p[2];
    if (pipe(p) != 0) {
        *saved_errno = errno;
        return -2;
    }
    pid_t writer = spawn_late_writer(p[1], 300000);

    struct itimerval it;
    memset(&it, 0, sizeof(it));
    it.it_value.tv_usec = 100000;
    fired = 0;
    setitimer(ITIMER_REAL, &it, NULL);

    char c;
    ssize_t n = read(p[0], &c, 1);
    *saved_errno = errno;

    waitpid(writer, NULL, 0);
    close(p[0]);
    close(p[1]);
    return n;
}

int main(void)
{
    int err = 0;

    install(SIGALRM, SA_RESTART);
    ssize_t n = read_across_alarm(&err);
    TEST("pipe read resumes after SA_RESTART");
    EXPECT_TRUE(n == 1 && fired == 1, "read did not resume after the handler");

    install(SIGALRM, 0);
    n = read_across_alarm(&err);
    TEST("pipe read gives EINTR without it");
    EXPECT_TRUE(n == -1 && err == EINTR && fired == 1,
                "read was not interrupted");

    /* The sibling exits first, so its SIGCHLD lands in the wait for the slow
     * child, which must still be the one reported.
     */
    install(SIGCHLD, SA_RESTART);
    fired = 0;
    pid_t slow = fork();
    if (slow == 0) {
        usleep(300000);
        _exit(7);
    }
    pid_t quick = fork();
    if (quick == 0)
        _exit(0);
    int status = 0;
    pid_t got = waitpid(slow, &status, 0);
    TEST("waitpid resumes across SIGCHLD");
    EXPECT_TRUE(got == slow && WIFEXITED(status) && WEXITSTATUS(status) == 7,
                "waitpid did not resume after the handler");
    waitpid(quick, NULL, 0);

    SUMMARY("test-sa-restart");
    return fails > 0 ? 1 : 0;
}
