#define _DEFAULT_SOURCE
#include "scan.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t library_base_length(const char *name) {
    const char *suffix = NULL;
    for (const char *next = name; (next = strstr(next, ".so")); next += 3) suffix = next;
    if (!suffix) return strlen(name);
    const char *version = suffix + 3;
    while (*version == '.') {
        ++version;
        size_t digits = strspn(version, "0123456789");
        if (digits == 0) return strlen(name);
        version += digits;
    }
    return *version ? strlen(name) : (size_t)(suffix + 3 - name);
}

static bool read_target_architecture(const char *path, Architecture *architecture) {
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat status;
    ElfInfo info = {0};
    bool valid = fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_size >= 0 &&
                 parse_elf_fd(fd, &status, &info) == ELF_OK && info.type == ET_DYN && !info.pie;
    if (valid) *architecture = info.architecture;
    free_elf_info(&info);
    close(fd);
    return valid;
}

bool prepare_target(const char *argument, TargetLibrary *target) {
    static const char *const directories[] = {
        "/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32",
        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu",
        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/arm-linux-gnueabihf", "/usr/lib/arm-linux-gnueabihf",
        "/lib/arm-linux-gnueabi", "/usr/lib/arm-linux-gnueabi", "/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu",
        "/lib/powerpc64le-linux-gnu", "/usr/lib/powerpc64le-linux-gnu", "/lib/s390x-linux-gnu", "/usr/lib/s390x-linux-gnu"
    };
    const char *slash = strrchr(argument, '/');
    target->name = slash ? slash + 1 : argument;
    if (slash && read_target_architecture(argument, &target->architecture))
        target->resolved_path = strdup(argument);
    if (!slash) {
        size_t length = strlen(argument);
        bool versioned = length >= 3 && !strcmp(argument + length - 3, ".so");
        bool literal = strpbrk(argument, "*?[\\") != NULL;
        for (int pass = 0; pass <= (versioned && !literal); ++pass) {
            for (size_t i = 0; i < sizeof(directories) / sizeof(*directories); ++i) {
                char pattern[4096];
                if (snprintf(pattern, sizeof(pattern), "%s/%s%s", directories[i], argument,
                             pass ? ".[0-9]*" : "") >= (int)sizeof(pattern)) continue;
                if (!pass) {
                    if (read_target_architecture(pattern, &target->architecture))
                        return (target->resolved_path = strdup(pattern)) != NULL;
                    continue;
                }
                glob_t candidates = {0};
                if (glob(pattern, 0, NULL, &candidates) == 0) {
                    for (size_t j = 0; j < candidates.gl_pathc; ++j) {
                        const char *path = candidates.gl_pathv[j];
                        if (library_base_length(strrchr(path, '/') + 1) != length ||
                            !read_target_architecture(path, &target->architecture)) continue;
                        target->resolved_path = strdup(path);
                        break;
                    }
                }
                globfree(&candidates);
                if (target->resolved_path) return true;
            }
        }
    }
    if (target->resolved_path) return true;
    fprintf(stderr, "Не удалось открыть ELF-библиотеку \"%s\". Укажите путь к файлу.\n", argument);
    return false;
}

static void *grow_array(void *array, size_t count, size_t size) {
    if (count >= SIZE_MAX / size) return NULL;
    return realloc(array, (count + 1) * size);
}

static bool append_usage(ScanResult *result, const char *name, Architecture architecture, const char *path, bool matches) {
    size_t index;
    for (index = 0; index < result->group_count; ++index) {
        const LibraryGroup *group = &result->groups[index];
        if ((architecture_key(group->architecture) == architecture_key(architecture)) &&
            !strcmp(name, group->name)) break;
    }
    if (index == result->group_count) {
        void *array = grow_array(result->groups, index, sizeof(*result->groups));
        if (!array) return false;
        result->groups = array;
        char *copy = strdup(name);
        if (!copy) return false;
        result->groups[index] = (LibraryGroup){.name = copy, .architecture = architecture};
        ++result->group_count;
    }
    LibraryGroup *group = &result->groups[index];
    void *array = grow_array(group->files, group->count, sizeof(*group->files));
    if (!array) return false;
    group->files = array;
    group->files[group->count++] = (Usage){path, matches};
    if (matches) ++group->matched;
    return true;
}

static bool collect_dependencies(const ElfInfo *info, const TargetLibrary *target, ScanResult *result, Executable *program) {
    bool exact = false;
    size_t base = library_base_length(target->name);
    bool compatible = architecture_key(target->architecture) == architecture_key(info->architecture);
    for (size_t i = 0; i < info->needed_count; ++i)
        if (!strcmp(info->needed[i], target->name)) exact = true;
    for (size_t i = 0; i < info->needed_count; ++i) {
        const char *name = info->needed[i];
        size_t j;
        for (j = 0; j < i; ++j)
            if (!strcmp(name, info->needed[j])) break;
        if (j != i) continue;
        bool matches = compatible && (exact ? !strcmp(name, target->name) :
                        (library_base_length(name) == base && !memcmp(name, target->name, base)));
        if (!append_usage(result, name, info->architecture, program->path, matches)) return false;
        program->matches |= matches;
    }
    if (program->matches) ++result->matched_programs;
    return true;
}

static void scan_warning(ScanResult *result, const char *path, const char *reason) {
    ++result->skipped;
    result->incomplete = true;
    fprintf(stderr, "Пропуск \"%s\": %s.\n", path, reason);
}

static bool inspect_scan_file(const char *path, const struct stat *expected, const TargetLibrary *target, ScanResult *result) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    struct stat status;
    if (fd < 0 || fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_size < 0 || status.st_dev != expected->st_dev || status.st_ino != expected->st_ino) {
        scan_warning(result, path, "файл недоступен или изменился");
        if (fd >= 0) close(fd);
        return true;
    }
    for (size_t i = 0; i < result->seen_count; ++i) {
        if (result->seen[i].device == status.st_dev && result->seen[i].inode == status.st_ino) {
            close(fd);
            return true;
        }
    }
    FileId *seen = grow_array(result->seen, result->seen_count, sizeof(*seen));
    if (!seen) {
        close(fd);
        return false;
    }
    result->seen = seen;
    seen[result->seen_count++] = (FileId){status.st_dev, status.st_ino};
    ElfInfo info;
    ElfStatus parsed = parse_elf_fd(fd, &status, &info);
    close(fd);
    if (parsed == ELF_NO_MEMORY) return false;
    if (parsed == ELF_IO_ERROR) {
        scan_warning(result, path, "ошибка чтения");
        return true;
    }
    ++result->inspected;
    if (parsed == ELF_INVALID) ++result->invalid;
    if (parsed != ELF_OK) return true;
    bool success = true;
    bool static_pie = info.type == ET_DYN && info.pie && !info.has_interp && !info.needed_count;
    if (info.type == ET_EXEC || (info.type == ET_DYN && info.has_interp) || static_pie) {
        Executable *programs = grow_array(result->programs, result->executables, sizeof(*programs));
        if (programs) result->programs = programs;
        char *copy = programs ? strdup(path) : NULL;
        if (!copy) {
            free_elf_info(&info);
            return false;
        }
        Executable *program = &programs[result->executables++];
        *program = (Executable){copy, info.architecture, info.needed_count,
                                false, !info.has_dynamic || static_pie};
        if (program->statically_linked) ++result->statics;
        else success = collect_dependencies(&info, target, result, program);
    } else if (info.type == ET_DYN) {
        ++result->shared;
    }
    free_elf_info(&info);
    return success;
}

bool scan_path(char *root, const TargetLibrary *target, ScanResult *result) {
    char *paths[] = {root, NULL};
    FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!tree) return false;
    bool success = true;
    for (;;) {
        errno = 0;
        FTSENT *entry = fts_read(tree);
        if (!entry) {
            if (errno) scan_warning(result, root, strerror(errno));
            break;
        }
        switch (entry->fts_info) {
        case FTS_D: case FTS_DP: break;
        case FTS_DNR: case FTS_ERR: case FTS_NS: case FTS_DC:
            scan_warning(result, entry->fts_path, entry->fts_errno ? strerror(entry->fts_errno) : "цикл каталогов");
            break;
        case FTS_F:
            success = inspect_scan_file(entry->fts_path, entry->fts_statp, target, result);
            break;
        default: ++result->skipped;
        }
        if (!success) break;
    }
    if (fts_close(tree) != 0) scan_warning(result, root, "ошибка закрытия каталогов");
    return success;
}

void free_scan_result(ScanResult *result) {
    for (size_t i = 0; i < result->group_count; ++i) {
        LibraryGroup *group = &result->groups[i];
        free(group->files);
        free(group->name);
    }
    free(result->groups);
    free(result->seen);
    for (size_t i = 0; i < result->executables; ++i) free(result->programs[i].path);
    free(result->programs);
}
