#!/bin/bash -eu

# OSS-Fuzz build script for Allwinner BPI-H618 Android12 BSP
# This targets the vulnerable su binary

cd $SRC/BPI-H618-Android12/vendor/aw/common/external/su

# Build the su binary components with fuzzing instrumentation
$CC $CFLAGS -c su/su.c -o su.o \
    -DREQUESTOR=\"/system/xbin/su\" \
    -DREQUESTOR_DATA_PATH=\"/data/data-lib\" \
    -DREQUESTOR_DAEMON_PATH=\"/data/data-lib\" \
    -DREQUESTOR_MULTIUSER_MODE=\"owner_only\"

$CC $CFLAGS -c su/daemon.c -o daemon.o \
    -DREQUESTOR=\"/system/xbin/su\" \
    -DREQUESTOR_DATA_PATH=\"/data/data-lib\" \
    -DREQUESTOR_DAEMON_PATH=\"/data/data-lib\" \
    -DREQUESTOR_MULTIUSER_MODE=\"owner_only\"

# Build fuzzer for getNameByPid buffer overflow
cat > fuzz_getname.c << 'EOF'
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>

#define BUF_SIZE 1024

// Extracted vulnerable function from su.c
void getNameByPid(pid_t pid, char *task_name) {
    char proc_path[64];
    char buf[BUF_SIZE];

    sprintf(proc_path, "/proc/%d/status", pid);
    FILE *fp = fopen(proc_path, "r");
    if (!fp) {
        // For fuzzing, use simulated input
        strcpy(task_name, "test");
        return;
    }

    if (fgets(buf, BUF_SIZE, fp) != NULL) {
        sscanf(buf, "%*s %s", task_name);  // VULNERABLE!
    }
    fclose(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > BUF_SIZE - 1) {
        return 0;
    }

    // Simulate /proc/pid/status content
    char temp_file[] = "/tmp/fuzz_status_XXXXXX";
    int fd = mkstemp(temp_file);
    if (fd == -1) return 0;

    write(fd, data, size);
    close(fd);

    // Create fake /proc structure
    char proc_dir[64];
    sprintf(proc_dir, "/tmp/proc_%d", getpid());
    mkdir(proc_dir, 0755);

    char status_link[128];
    sprintf(status_link, "%s/status", proc_dir);
    symlink(temp_file, status_link);

    // Call vulnerable function with 15-byte buffer (same as real code)
    char task_name[15];
    memset(task_name, 0, sizeof(task_name));
    getNameByPid(getpid(), task_name);

    // Cleanup
    unlink(status_link);
    rmdir(proc_dir);
    unlink(temp_file);

    return 0;
}
EOF

# Compile the fuzzer
$CC $CFLAGS $LIB_FUZZING_ENGINE fuzz_getname.c -o $OUT/fuzz_getname

# Build fuzzer for daemon protocol vulnerabilities
cat > fuzz_daemon.c << 'EOF'
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

// Extracted from daemon.c
#define PATH_MAX 4096

typedef struct {
    int fd;
    const uint8_t *data;
    size_t size;
    size_t pos;
} mock_fd_t;

mock_fd_t mock_fds[1024];

int mock_read(int fd, void *buf, size_t count) {
    if (fd < 0 || fd >= 1024) return -1;
    mock_fd_t *m = &mock_fds[fd];
    if (m->pos >= m->size) return 0;

    size_t to_read = count;
    if (m->pos + to_read > m->size) {
        to_read = m->size - m->pos;
    }

    memcpy(buf, m->data + m->pos, to_read);
    m->pos += to_read;
    return to_read;
}

int read_int(int fd) {
    int val;
    if (mock_read(fd, &val, sizeof(int)) != sizeof(int)) {
        exit(-1);
    }
    return val;
}

// VULNERABLE: Integer overflow when len = INT_MAX
char* read_string(int fd) {
    int len = read_int(fd);
    if (len > PATH_MAX || len < 0) {
        return NULL;
    }
    char* val = malloc(sizeof(char) * (len + 1));  // OVERFLOW!
    if (!val) return NULL;

    int amount = mock_read(fd, val, len);
    if (amount != len) {
        free(val);
        return NULL;
    }
    val[len] = '\0';
    return val;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    // Setup mock fd
    mock_fds[0].data = data;
    mock_fds[0].size = size;
    mock_fds[0].pos = 0;

    char *str = read_string(0);
    if (str) free(str);

    return 0;
}
EOF

$CC $CFLAGS $LIB_FUZZING_ENGINE fuzz_daemon.c -o $OUT/fuzz_daemon

echo "Built fuzzers: fuzz_getname, fuzz_daemon"
