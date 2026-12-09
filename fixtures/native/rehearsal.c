#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static unsigned records;
static long tid;

static void marker(const char *kind, const char *format, ...) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        exit(2);
    }
    uint64_t ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
    printf("%s\t%" PRIx64 "\t%d", kind, ns, (int)getpid());
    if (format) {
        va_list args;
        va_start(args, format);
        putchar('\t');
        vprintf(format, args);
        va_end(args);
    }
    putchar('\n');
    records++;
}

static void observe(void *received) {
    marker("PROBE", "%ld\t%" PRIxPTR, tid, (uintptr_t)received);
}

static void register_code(void *entry, const char *alias, const char *map_id) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        exit(3);
    }
    char *line = NULL;
    size_t capacity = 0;
    int found = 0;
    while (getline(&line, &capacity, maps) > 0) {
        uintptr_t first, end, offset;
        char permissions[5];
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR, &first, &end, permissions, &offset) != 4) {
            continue;
        }
        if (permissions[2] == 'x' && (uintptr_t)entry >= first && (uintptr_t)entry < end) {
            marker("MAP", "%s\t%" PRIxPTR "\t%" PRIxPTR "\t%" PRIxPTR "\t%s",
                   map_id, first, end, offset, alias);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(maps);
    if (!found) {
        exit(4);
    }
}

typedef int (*provider)(void (*)(void *), const unsigned char *, size_t);

static void exercise(const char *path, const char *alias, const char *phase, const char *map_id, int lose_map) {
    static const unsigned char message[] = "cipher route fixture";
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        exit(5);
    }
    void *entry = dlsym(handle, "provider_digest");
    if (!entry) {
        exit(6);
    }
    register_code(entry, alias, map_id);
    marker("ENTER", "%ld\t%s\t%s", tid, phase, map_id);
    if (lose_map) {
        marker("LOSS", "maps\t1");
    }
    provider call = (provider)entry;
    if (call(observe, message, sizeof(message) - 1) < 0) {
        exit(7);
    }
    marker("LEAVE", "%ld\t%s", tid, map_id);
    if (dlclose(handle) != 0) {
        exit(8);
    }
    marker("UNMAP", "%s", map_id);
}

/* 长录制：每轮在同一阶段实例内对真实映射地址重复探针，轮次与探针数均可复跑配置。 */
static void exercise_long(const char *path, const char *alias, const char *phase,
                          unsigned round, unsigned probes) {
    static const unsigned char message[] = "cipher route long recording";
    char map_id[96];
    snprintf(map_id, sizeof(map_id), "round-%u", round);
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        exit(5);
    }
    void *entry = dlsym(handle, "provider_digest");
    if (!entry) {
        exit(6);
    }
    register_code(entry, alias, map_id);
    marker("ENTER", "%ld\t%s\t%s", tid, phase, map_id);
    provider call = (provider)entry;
    for (unsigned index = 0; index < probes; index += 1) {
        if (call(observe, message, sizeof(message) - 1) < 0) {
            exit(7);
        }
    }
    marker("LEAVE", "%ld\t%s", tid, map_id);
    if (dlclose(handle) != 0) {
        exit(8);
    }
    marker("UNMAP", "%s", map_id);
}

static unsigned parse_arg(const char *text, const char *name, unsigned maximum) {
    if (!text || !*text) {
        fprintf(stderr, "%s 缺失\n", name);
        exit(1);
    }
    char *end = NULL;
    unsigned long value = strtoul(text, &end, 10);
    if (*end != '\0' || value == 0 || value > maximum) {
        fprintf(stderr, "%s 超出范围\n", name);
        exit(1);
    }
    return (unsigned)value;
}

struct merge_line {
    uint64_t ns;
    pid_t pid;
    char *text;
};

static int merge_compare(const void *left, const void *right) {
    const struct merge_line *a = left;
    const struct merge_line *b = right;
    if (a->ns < b->ns) {
        return -1;
    }
    if (a->ns > b->ns) {
        return 1;
    }
    if (a->pid < b->pid) {
        return -1;
    }
    if (a->pid > b->pid) {
        return 1;
    }
    return strcmp(a->text, b->text);
}

/* 交错模式：两个子进程各自产生真实探针，父进程按单调时钟归并，pid 区分执行实例。 */
static int run_interleave(unsigned child_rounds) {
    enum { CHILDREN = 2 };
    char paths[CHILDREN][64];
    pid_t children[CHILDREN];
    for (int index = 0; index < CHILDREN; index += 1) {
        snprintf(paths[index], sizeof(paths[index]), "/tmp/cipher-route-%d.log", (int)getpid() * 10 + index);
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid == 0) {
            if (freopen(paths[index], "w", stdout) == NULL) {
                perror("freopen");
                _exit(10);
            }
            tid = syscall(SYS_gettid);
            char role[32];
            snprintf(role, sizeof(role), "worker-%d", index);
            marker("OPEN", "%s", role);
            for (unsigned round = 0; round < child_rounds; round += 1) {
                exercise_long(index == 0 ? "./legacy.so" : "./candidate.so",
                              index == 0 ? "legacy" : "candidate",
                              "seal", round, 8);
            }
            marker("EXIT", NULL);
            if (fflush(stdout) != 0) {
                _exit(9);
            }
            _exit(0);
        }
        children[index] = pid;
    }
    int status = 0;
    for (int index = 0; index < CHILDREN; index += 1) {
        waitpid(children[index], &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "child %d (pid %d) failed status=%d\n", index, (int)children[index], status);
            return 11;
        }
    }

    size_t capacity = 1024;
    struct merge_line *rows = calloc(capacity, sizeof(*rows));
    if (!rows) {
        return 12;
    }
    size_t count = 0;
    for (int index = 0; index < CHILDREN; index += 1) {
        FILE *source = fopen(paths[index], "r");
        if (!source) {
            fprintf(stderr, "cannot open child log: %s\n", paths[index]);
            return 13;
        }
        char *line = NULL;
        size_t line_cap = 0;
        while (getline(&line, &line_cap, source) > 0) {
            if (strncmp(line, "CIPHER-MARKERS\t1", 16) == 0) {
                continue;
            }
            char *copy = strdup(line);
            if (!copy) {
                return 12;
            }
            char *kind = strtok(copy, "\t");
            char *ns_text = kind ? strtok(NULL, "\t") : NULL;
            char *pid_text = ns_text ? strtok(NULL, "\t") : NULL;
            if (!kind || !ns_text || !pid_text) {
                fprintf(stderr, "merge parse columns: %s", line);
                free(copy);
                return 14;
            }
            char *end = NULL;
            unsigned long long ns_value = strtoull(ns_text, &end, 16);
            if (*end != '\0' && *end != '\n') {
                fprintf(stderr, "merge parse ns: %s", line);
                free(copy);
                return 14;
            }
            long parsed_pid = strtol(pid_text, &end, 10);
            if (parsed_pid <= 0) {
                fprintf(stderr, "merge parse pid: %s", line);
                free(copy);
                return 14;
            }
            int pid_value = (int)parsed_pid;
            free(copy);
            if (count == capacity) {
                capacity *= 2;
                rows = realloc(rows, capacity * sizeof(*rows));
                if (!rows) {
                    return 12;
                }
            }
            rows[count].ns = ns_value;
            rows[count].pid = pid_value;
            rows[count].text = strdup(line);
            if (!rows[count].text) {
                return 12;
            }
            count += 1;
        }
        free(line);
        fclose(source);
        unlink(paths[index]);
    }
    qsort(rows, count, sizeof(*rows), merge_compare);
    puts("CIPHER-MARKERS\t1");
    for (size_t index = 0; index < count; index += 1) {
        fputs(rows[index].text, stdout);
        free(rows[index].text);
    }
    free(rows);
    printf("COMPLETE\t%u\n", (unsigned)count);
    return fflush(stdout) == 0 ? 0 : 9;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        return 1;
    }
    tid = syscall(SYS_gettid);
    if (!strcmp(argv[1], "baseline") || !strcmp(argv[1], "candidate") || !strcmp(argv[1], "loss")) {
        puts("CIPHER-MARKERS\t1");
        marker("OPEN", "worker");
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 0);
        if (!strcmp(argv[1], "baseline")) {
            exercise("./legacy.so", "legacy", "seal", "message", 0);
        } else {
            exercise("./candidate.so", "candidate", "seal", "message", !strcmp(argv[1], "loss"));
        }
        marker("EXIT", NULL);
        printf("COMPLETE\t%u\n", records);
        return fflush(stdout) == 0 ? 0 : 9;
    }
    if (!strcmp(argv[1], "long")) {
        unsigned rounds = argc > 2 ? parse_arg(argv[2], "轮次", 1000000) : 9000;
        unsigned probes = argc > 3 ? parse_arg(argv[3], "每轮探针", 100000) : 32;
        puts("CIPHER-MARKERS\t1");
        marker("OPEN", "worker");
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 0);
        for (unsigned round = 0; round < rounds; round += 1) {
            exercise_long("./candidate.so", "candidate", "seal", round, probes);
        }
        marker("EXIT", NULL);
        printf("COMPLETE\t%u\n", records);
        return fflush(stdout) == 0 ? 0 : 9;
    }
    if (!strcmp(argv[1], "interleave")) {
        unsigned rounds = argc > 2 ? parse_arg(argv[2], "子进程轮次", 100000) : 40;
        return run_interleave(rounds);
    }
    return 1;
}
