/*
 * Host symlinks with absolute targets, read in the guest's namespace
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A link in a host directory outside the sysroot names its absolute target
 * from the guest's root, as every link does on Linux. A venv's bin/python
 * pointing at /opt/... is the case that broke: the host kernel looked for
 * /opt/... on macOS and the guest saw ENOENT. The harness (mk/tests.mk) passes
 * the host directory as argv[1]; the links in it are described there.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

static const char *host;

static const char *at(const char *leaf)
{
    static char path[4096];
    snprintf(path, sizeof(path), "%s/%s", host, leaf);
    return path;
}

/* Whether @path opens and starts with @want. */
static int reads(const char *path, const char *want)
{
    char buf[64] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n > 0 && !strncmp(buf, want, strlen(want));
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--child"))
        return 42;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <host-dir>\n", argv[0]);
        return 1;
    }
    host = argv[1];

    printf("test-sysroot-host-links: absolute targets of host links\n");

    TEST("final link reaches the sysroot");
    EXPECT_TRUE(reads(at("abs-file"), "in-sysroot"), "abs-file");

    TEST("intermediate link reaches the sysroot");
    EXPECT_TRUE(reads(at("abs-dir/real.txt"), "in-sysroot"), "abs-dir");

    TEST("relative link then absolute link");
    EXPECT_TRUE(reads(at("rel-to-abs/real.txt"), "in-sysroot"), "rel-to-abs");

    TEST("target the sysroot lacks stays on the host");
    EXPECT_TRUE(reads(at("host-abs"), "host-plain"), "host-abs");

    TEST("readlink returns the stored bytes");
    {
        char target[256];
        ssize_t n = readlink(at("abs-file"), target, sizeof(target) - 1);
        if (n >= 0)
            target[n] = '\0';
        EXPECT_TRUE(n >= 0 && !strcmp(target, "/opt/py/real.txt"), "readlink");
    }

    TEST("lstat sees the link itself");
    {
        struct stat st;
        EXPECT_TRUE(lstat(at("abs-file"), &st) == 0 && S_ISLNK(st.st_mode),
                    "lstat");
    }

    TEST("link loop is ELOOP");
    EXPECT_ERRNO(open(at("loop"), O_RDONLY), ELOOP, "loop");

    TEST("create below an intermediate link");
    {
        int fd = open(at("abs-dir/made.txt"), O_CREAT | O_WRONLY, 0644);
        struct stat st;
        if (fd >= 0)
            close(fd);
        EXPECT_TRUE(fd >= 0 && stat("/opt/py/made.txt", &st) == 0, "create");
    }

    TEST("exec through a host link");
    {
        pid_t pid = fork();
        if (pid == 0) {
            execl(at("self"), "self", "--child", (char *) NULL);
            _exit(127);
        }
        int status = 0;
        EXPECT_TRUE(pid > 0 && waitpid(pid, &status, 0) == pid &&
                        WIFEXITED(status) && WEXITSTATUS(status) == 42,
                    "exec");
    }

    TEST("relative name from a host cwd");
    EXPECT_TRUE(chdir(host) == 0 && reads("abs-dir/real.txt", "in-sysroot"),
                "relative");

    SUMMARY("test-sysroot-host-links");
    return fails > 0 ? 1 : 0;
}
