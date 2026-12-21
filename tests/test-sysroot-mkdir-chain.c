/*
 * Creates of names the host holds, made from the root down
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * CMake makes a directory by calling mkdir on every prefix of it, from the
 * root, and ignores EEXIST. The sysroot always holds "/", so the first host
 * name, such as /Users, used to be created in the sysroot, and so was every
 * name after it: the host path was rebuilt inside the sysroot, and later
 * renames between it and the host failed with EXDEV. The harness passes a host
 * directory as argv[1] and checks where the file landed.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test-harness.h"

int passes = 0, fails = 0;

/* mkdir every prefix of @path from the root, as CMake does. */
static int mkdir_from_root(const char *path)
{
    char prefix[4096];
    size_t len = strlen(path);

    if (len >= sizeof(prefix))
        return -1;
    for (size_t i = 1; i <= len; i++) {
        if (path[i] != '/' && path[i] != '\0')
            continue;
        memcpy(prefix, path, i);
        prefix[i] = '\0';
        if (mkdir(prefix, 0755) < 0 && errno != EEXIST)
            return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    char leaf[4096], file[4096];
    struct stat st;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <host-dir>\n", argv[0]);
        return 1;
    }

    printf("test-sysroot-mkdir-chain: creates of host-held names\n");

    TEST("mkdir of the host directory is EEXIST");
    EXPECT_ERRNO(mkdir(argv[1], 0755), EEXIST, "host dir");

    TEST("mkdir of a top-level host name is EEXIST");
    if (stat("/Users", &st) == 0)
        EXPECT_ERRNO(mkdir("/Users", 0755), EEXIST, "/Users");
    else
        PASS();

    TEST("root-down mkdir reaches a new leaf");
    snprintf(leaf, sizeof(leaf), "%s/made/by/cmake", argv[1]);
    EXPECT_EQ(mkdir_from_root(leaf), 0, "mkdir chain");

    TEST("a file created in the leaf opens");
    snprintf(file, sizeof(file), "%s/f", leaf);
    {
        int fd = open(file, O_CREAT | O_WRONLY, 0644);
        if (fd >= 0)
            close(fd);
        EXPECT_TRUE(fd >= 0, "create");
    }

    TEST("a rename from the host dir into the leaf");
    {
        char src[4096], dst[4096];
        snprintf(src, sizeof(src), "%s/src.txt", argv[1]);
        snprintf(dst, sizeof(dst), "%s/moved.txt", leaf);
        int fd = open(src, O_CREAT | O_WRONLY, 0644);
        if (fd >= 0)
            close(fd);
        EXPECT_EQ(rename(src, dst), 0, "rename");
    }

    SUMMARY("test-sysroot-mkdir-chain");
    return fails > 0 ? 1 : 0;
}
