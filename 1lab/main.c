#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef enum { TEXT_TXT, TEXT_HTML, TEXT_JSON } TextFormat;

typedef struct {
    const char *library, *directory, *reports[3];
} Options;

typedef struct {
    uint16_t machine;
    unsigned char elf_class, byte_order;
} Architecture;

typedef struct {
    const char *name;
    char *resolved_path;
    Architecture architecture;
} TargetLibrary;

typedef struct {
    Architecture architecture;
    uint16_t type;
    bool has_interp, has_dynamic;
    unsigned char *image;
    const char **needed;
    size_t needed_count;
} ElfInfo;

typedef struct {
    dev_t device;
    ino_t inode;
} FileId;

typedef struct {
    char *path;
    bool matches;
} Usage;

typedef struct {
    char *name;
    Architecture architecture;
    Usage *files;
    size_t count, matched;
} LibraryGroup;

typedef struct {
    LibraryGroup *groups;
    size_t group_count, library_count;
    FileId *seen;
    size_t seen_count;
    size_t inspected, executables, statics, shared, invalid, skipped, matched_programs;
    bool incomplete;
} ScanResult;

static void print_help(const char *program) {
    printf("Использование: %s [опции] БИБЛИОТЕКА КАТАЛОГ\n"
           "Обратный поиск прямых зависимостей DT_NEEDED в ELF32/ELF64.\n"
           "Библиотека задаётся именем или путём.\n"
           "  -h, --help     Справка\n  --txt ПУТЬ     Текстовый отчёт\n"
           "  --html ПУТЬ    HTML-отчёт\n"
           "  --json ПУТЬ    Отчёт JSON\n"
           "Форматы можно сочетать. Существующие файлы не перезаписываются.\n"
           "Примеры:\n  %s libc.so.6 /usr/bin\n"
           "  %s --txt result.txt --html result.html --json result.json libm.so.6 /usr/bin\n", program, program, program);
}

static int parse_options(int argc, char **argv, Options *options) {
    static const struct option long_options[] = {
        {"txt", required_argument, NULL, TEXT_TXT},
        {"html", required_argument, NULL, TEXT_HTML},
        {"json", required_argument, NULL, TEXT_JSON},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    int option;
    bool help = false;
    opterr = 0;
    while ((option = getopt_long(argc, argv, ":h", long_options, NULL)) != -1) {
        if (option == 'h') {
            help = true;
            continue;
        }
        if (option < TEXT_TXT || option > TEXT_JSON || options->reports[option] || !optarg[0]) return -1;
        options->reports[option] = optarg;
    }
    if (help) return 1;
    if (argc - optind != 2 || !argv[optind][0] || !argv[optind + 1][0]) return -1;
    options->library = argv[optind];
    options->directory = argv[optind + 1];
    for (size_t i = 0; i < 3; ++i)
        for (size_t j = i + 1; j < 3; ++j)
            if (options->reports[i] && options->reports[j] && strcmp(options->reports[i], options->reports[j]) == 0) return -1;
    return 0;
}

typedef struct {
    const unsigned char *data;
    uint64_t size, phoff;
    uint16_t phnum;
    bool is64, little;
} ElfFile;

typedef struct {
    uint32_t type;
    uint64_t offset, vaddr, filesz, memsz;
} ProgramHeader;

static bool range_valid(uint64_t offset, uint64_t length, uint64_t size) {
    return offset <= size && length <= size - offset;
}

static bool read_at(int fd, void *buffer, size_t size, uint64_t offset) {
    unsigned char *bytes = buffer;
    while (size) {
        ssize_t count = pread(fd, bytes, size > 65536 ? 65536 : size, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            if (!count) errno = EIO;
            return false;
        }
        bytes += count;
        offset += (uint64_t)count;
        size -= (size_t)count;
    }
    errno = 0;
    return true;
}

static const unsigned char *file_span(const ElfFile *file, uint64_t offset, uint64_t size) {
    return range_valid(offset, size, file->size) ? file->data + offset : NULL;
}

static uint64_t decode_uint(const unsigned char *bytes, size_t size, bool little) {
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i) value = (value << 8) | bytes[little ? size - i - 1 : i];
    return value;
}

static void free_elf_info(ElfInfo *info) {
    free(info->needed);
    free(info->image);
    *info = (ElfInfo){0};
}

static bool read_elf_header(ElfFile *file, ElfInfo *info) {
    const unsigned char *header = file->data;
    if (file->size < EI_NIDENT || memcmp(header, ELFMAG, SELFMAG) ||
        (header[EI_CLASS] != ELFCLASS32 && header[EI_CLASS] != ELFCLASS64) ||
        (header[EI_DATA] != ELFDATA2LSB && header[EI_DATA] != ELFDATA2MSB) || header[EI_VERSION] != EV_CURRENT) return false;
    file->is64 = header[EI_CLASS] == ELFCLASS64;
    file->little = header[EI_DATA] == ELFDATA2LSB;
    size_t header_size = file->is64 ? 64 : 52;
    if (file->size < header_size) return false;
    info->architecture = (Architecture){(uint16_t)decode_uint(header + 18, 2, file->little), header[EI_CLASS], header[EI_DATA]};
    info->type = (uint16_t)decode_uint(header + 16, 2, file->little);
    file->phoff = decode_uint(header + (file->is64 ? 32 : 28), file->is64 ? 8 : 4, file->little);
    size_t pos = file->is64 ? 52 : 40;
    uint64_t ehsize = decode_uint(header + pos, 2, file->little);
    uint64_t phentsize = decode_uint(header + pos + 2, 2, file->little);
    file->phnum = (uint16_t)decode_uint(header + pos + 4, 2, file->little);
    return file->phnum != PN_XNUM && decode_uint(header + 20, 4, file->little) == EV_CURRENT &&
           ehsize == header_size && (!file->phnum || (phentsize == (file->is64 ? 56U : 32U) && file->phoff >= header_size)) &&
           range_valid(file->phoff, (uint64_t)file->phnum * phentsize, file->size);
}

static bool read_program_header(const ElfFile *file, size_t index, ProgramHeader *ph) {
    const unsigned char *bytes = file_span(file, file->phoff + index * (file->is64 ? 56U : 32U), file->is64 ? 56 : 32);
    if (!bytes) return false;
    size_t word = file->is64 ? 8 : 4;
    ph->type = (uint32_t)decode_uint(bytes, 4, file->little);
    ph->offset = decode_uint(bytes + (file->is64 ? 8 : 4), word, file->little);
    ph->vaddr = decode_uint(bytes + (file->is64 ? 16 : 8), word, file->little);
    ph->filesz = decode_uint(bytes + (file->is64 ? 32 : 16), word, file->little);
    ph->memsz = decode_uint(bytes + (file->is64 ? 40 : 20), word, file->little);
    if (!range_valid(ph->offset, ph->filesz, file->size)) return false;
    if (ph->type == PT_LOAD) {
        uint64_t align = decode_uint(bytes + (file->is64 ? 48 : 28), word, file->little);
        uint64_t maxaddr = file->is64 ? UINT64_MAX : UINT32_MAX;
        if (ph->filesz > ph->memsz || ph->memsz > maxaddr - ph->vaddr ||
            (align > 1 && ((align & (align - 1)) || ph->vaddr % align != ph->offset % align))) return false;
    }
    return true;
}

static const unsigned char *virtual_span(const ElfFile *file, uint64_t address, uint64_t size) {
    const unsigned char *found = NULL;
    for (size_t i = 0; i < file->phnum; ++i) {
        ProgramHeader ph;
        if (!read_program_header(file, i, &ph)) return NULL;
        if (ph.type != PT_LOAD || address < ph.vaddr || !range_valid(address - ph.vaddr, size, ph.filesz)) continue;
        const unsigned char *candidate = file_span(file, ph.offset + (address - ph.vaddr), size);
        if (found && candidate != found) return NULL;
        found = candidate;
    }
    return found;
}

static bool read_dynamic(const ElfFile *file, const ProgramHeader *dynamic, ElfInfo *info) {
    size_t step = file->is64 ? 16 : 8;
    const unsigned char *entries = file_span(file, dynamic->offset, dynamic->filesz);
    if (!entries || !dynamic->filesz || dynamic->filesz % step) return false;
    uint64_t strtab = 0, strsz = 0;
    bool have_table = false, have_size = false;
    size_t needed = 0, length = 0;
    for (; length < dynamic->filesz; length += step) {
        uint64_t tag = decode_uint(entries + length, step / 2, file->little);
        uint64_t value = decode_uint(entries + length + step / 2, step / 2, file->little);
        if (tag == DT_NULL) break;
        if (tag == DT_STRTAB) {
            if (have_table && strtab != value) return false;
            strtab = value;
            have_table = true;
        } else if (tag == DT_STRSZ) {
            if (have_size && strsz != value) return false;
            strsz = value;
            have_size = true;
        } else if (tag == DT_NEEDED) ++needed;
    }
    if (length == dynamic->filesz) return false;
    if (!needed && !have_table && !have_size) return true;
    const unsigned char *strings = virtual_span(file, strtab, strsz);
    if (!have_table || !have_size || !strsz || !strings || strings[0] || strings[strsz - 1]) return false;
    if (needed > SIZE_MAX / sizeof(*info->needed)) return false;
    if (needed && !(info->needed = calloc(needed, sizeof(*info->needed)))) return false;
    for (size_t pos = 0; pos < length; pos += step) {
        if (decode_uint(entries + pos, step / 2, file->little) != DT_NEEDED) continue;
        uint64_t index = decode_uint(entries + pos + step / 2, step / 2, file->little);
        if (index >= strsz || !strings[index] || !memchr(strings + index, 0, (size_t)(strsz - index))) return false;
        info->needed[info->needed_count++] = (const char *)strings + index;
    }
    return true;
}

typedef enum { ELF_OK, ELF_NOT_ELF, ELF_INVALID, ELF_IO_ERROR, ELF_NO_MEMORY } ElfStatus;

static ElfStatus parse_elf_fd(int fd, const struct stat *status, ElfInfo *info) {
    *info = (ElfInfo){0};
    unsigned char signature[SELFMAG];
    errno = 0;
    if (status->st_size < SELFMAG) return ELF_NOT_ELF;
    if (!read_at(fd, signature, sizeof(signature), 0)) return ELF_IO_ERROR;
    if (memcmp(signature, ELFMAG, SELFMAG)) return ELF_NOT_ELF;
    if ((uint64_t)status->st_size > SIZE_MAX) return ELF_NO_MEMORY;
    ElfFile file = {.size = (uint64_t)status->st_size};
    info->image = malloc((size_t)file.size);
    if (!info->image) return ELF_NO_MEMORY;
    file.data = info->image;
    ElfStatus result = ELF_INVALID;
    if (!read_at(fd, info->image, (size_t)file.size, 0)) {
        result = ELF_IO_ERROR;
        goto done;
    }
    if (!read_elf_header(&file, info)) goto done;
    ProgramHeader dynamic = {0};
    for (size_t i = 0; i < file.phnum; ++i) {
        ProgramHeader ph;
        if (!read_program_header(&file, i, &ph)) goto done;
        if (ph.type == PT_INTERP) {
            const unsigned char *text = file_span(&file, ph.offset, ph.filesz);
            if (info->has_interp || ph.filesz < 2 || !text || text[ph.filesz - 1]) goto done;
            info->has_interp = true;
        } else if (ph.type == PT_DYNAMIC) {
            if (info->has_dynamic) goto done;
            dynamic = ph;
            info->has_dynamic = true;
        }
    }
    if (info->has_dynamic && !read_dynamic(&file, &dynamic, info)) goto done;
    result = ELF_OK;
done:
    if (result != ELF_OK) {
        if (errno == ENOMEM) result = ELF_NO_MEMORY;
        free_elf_info(info);
    }
    return result;
}

static char *join_path(const char *directory, const char *name) {
    size_t left = strlen(directory), right = strlen(name);
    if (left > SIZE_MAX - 2 || right > SIZE_MAX - left - 2) return NULL;
    char *path = malloc(left + right + 2);
    if (path == NULL) return NULL;
    memcpy(path, directory, left);
    path[left] = '/';
    memcpy(path + left + 1, name, right + 1);
    return path;
}

static bool same_architecture(Architecture left, Architecture right) {
    return left.machine == right.machine && left.elf_class == right.elf_class && left.byte_order == right.byte_order;
}

static size_t library_base_length(const char *name) {
    const char *suffix = strstr(name, ".so");
    if (suffix == NULL) return strlen(name);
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
    unsigned char header[64];
    bool valid = false;
    if (fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_size >= 0) {
        size_t size = status.st_size < 64 ? (size_t)status.st_size : 64;
        ElfFile file = {.data = header, .size = (uint64_t)status.st_size};
        valid = read_at(fd, header, size, 0) && read_elf_header(&file, &info) && info.type == ET_DYN;
    }
    close(fd);
    *architecture = info.architecture;
    return valid;
}

static bool prepare_target(const char *argument, TargetLibrary *target) {
    static const char *const directories[] = {
        "/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32",
        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu",
        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/arm-linux-gnueabihf", "/usr/lib/arm-linux-gnueabihf",
        "/lib/arm-linux-gnueabi", "/usr/lib/arm-linux-gnueabi", "/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu",
        "/lib/powerpc64le-linux-gnu", "/usr/lib/powerpc64le-linux-gnu", "/lib/s390x-linux-gnu", "/usr/lib/s390x-linux-gnu"
    };
    *target = (TargetLibrary){0};
    const char *slash = strrchr(argument, '/');
    target->name = slash ? slash + 1 : argument;
    if (!target->name[0] || !strcmp(target->name, ".") || !strcmp(target->name, "..")) return false;
    size_t count = slash ? 1 : sizeof(directories) / sizeof(directories[0]);
    for (size_t i = 0; i < count; ++i) {
        char *path = slash ? strdup(argument) : join_path(directories[i], target->name);
        if (path == NULL) return false;
        if (read_target_architecture(path, &target->architecture)) {
            target->resolved_path = path;
            return true;
        }
        free(path);
    }
    fprintf(stderr, "Не удалось прочитать библиотеку \"%s\" как ELF ET_DYN. Архитектура не проверена.\n", argument);
    return slash == NULL;
}

static void *grow_array(void *array, size_t count, size_t size) {
    if (count >= SIZE_MAX / size) return NULL;
    return realloc(array, (count + 1) * size);
}

static bool append_usage(ScanResult *result, const char *name, Architecture architecture, const char *path, bool matches) {
    size_t index;
    for (index = 0; index < result->group_count; ++index) {
        const LibraryGroup *group = &result->groups[index];
        if (same_architecture(group->architecture, architecture) &&
            ((!name && !group->name) || (name && group->name && !strcmp(name, group->name)))) break;
    }
    if (index == result->group_count) {
        void *array = grow_array(result->groups, index, sizeof(*result->groups));
        if (!array) return false;
        result->groups = array;
        char *copy = name ? strdup(name) : NULL;
        if (name && !copy) return false;
        result->groups[index] = (LibraryGroup){.name = copy, .architecture = architecture};
        ++result->group_count;
        if (name) ++result->library_count;
    }
    LibraryGroup *group = &result->groups[index];
    void *array = grow_array(group->files, group->count, sizeof(*group->files));
    if (!array) return false;
    group->files = array;
    char *copy = strdup(path);
    if (!copy) return false;
    group->files[group->count++] = (Usage){copy, matches};
    if (matches) ++group->matched;
    return true;
}

static bool collect_dependencies(const char *path, const ElfInfo *info, const TargetLibrary *target, ScanResult *result) {
    bool exact = false, matched = false;
    size_t base = library_base_length(target->name);
    bool compatible = !target->resolved_path || same_architecture(target->architecture, info->architecture);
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
        if (!append_usage(result, name, info->architecture, path, matches)) return false;
        matched = matched || matches;
    }
    if (matched) ++result->matched_programs;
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
    if (info.type == ET_EXEC || (info.type == ET_DYN && info.has_interp)) {
        ++result->executables;
        if (info.type == ET_EXEC && !info.has_dynamic) {
            success = append_usage(result, NULL, info.architecture, path, false);
            if (success) ++result->statics;
        } else success = collect_dependencies(path, &info, target, result);
    } else if (info.type == ET_DYN) {
        ++result->shared;
    }
    free_elf_info(&info);
    return success;
}

static bool scan_path(const char *path, unsigned depth, const TargetLibrary *target, ScanResult *result) {
    struct stat status;
    if (lstat(path, &status) != 0) {
        scan_warning(result, path, strerror(errno));
        return true;
    }
    if (!S_ISREG(status.st_mode) && !S_ISDIR(status.st_mode)) {
        ++result->skipped;
        return true;
    }
    for (size_t i = 0; i < result->seen_count; ++i)
        if (result->seen[i].device == status.st_dev && result->seen[i].inode == status.st_ino) return true;
    void *array = grow_array(result->seen, result->seen_count, sizeof(*result->seen));
    if (!array) return false;
    result->seen = array;
    result->seen[result->seen_count++] = (FileId){status.st_dev, status.st_ino};
    if (S_ISREG(status.st_mode)) return inspect_scan_file(path, &status, target, result);
    if (depth >= 128) {
        scan_warning(result, path, "достигнута глубина 128 каталогов");
        return true;
    }
    DIR *directory = opendir(path);
    struct stat opened;
    if (directory == NULL || fstat(dirfd(directory), &opened) != 0 ||
        opened.st_dev != status.st_dev || opened.st_ino != status.st_ino) {
        scan_warning(result, path, "каталог недоступен или изменился");
        if (directory != NULL) closedir(directory);
        return true;
    }
    bool success = true;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(directory);
        if (entry == NULL) {
            if (errno != 0) scan_warning(result, path, strerror(errno));
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        char *child = join_path(path, entry->d_name);
        success = child != NULL && scan_path(child, depth + 1, target, result);
        free(child);
        if (!success) break;
    }
    if (closedir(directory) != 0) scan_warning(result, path, "ошибка закрытия каталога");
    return success;
}

static void free_scan_result(ScanResult *result) {
    for (size_t i = 0; i < result->group_count; ++i) {
        LibraryGroup *group = &result->groups[i];
        for (size_t j = 0; j < group->count; ++j) free(group->files[j].path);
        free(group->files);
        free(group->name);
    }
    free(result->groups);
    free(result->seen);
}

static size_t utf8_width(const unsigned char *text, size_t remaining) {
    unsigned char first = text[0];
    if (first < 0x80) return 1;
    if (first < 0xc2 || first > 0xf4) return 0;
    size_t width = first >= 0xe0 ? 3 : 2;
    if (first >= 0xf0) width = 4;
    uint32_t value = first & (0x7fU >> width);
    if (remaining < width) return 0;
    for (size_t i = 1; i < width; ++i) {
        if ((text[i] & 0xc0) != 0x80) return 0;
        value = (value << 6) | (text[i] & 0x3f);
    }
    if ((width == 2 && value < 0x80) || (width == 3 && value < 0x800) || (width == 4 && value < 0x10000) || value > 0x10ffff ||
        (value >= 0xd800 && value <= 0xdfff))
        return 0;
    return width;
}

static void write_text(FILE *output, const char *text, TextFormat format) {
    if (text == NULL) {
        fputs(format == TEXT_JSON ? "null" : "не определено", output);
        return;
    }
    if (format == TEXT_JSON) fputc('"', output);
    static const char symbols[] = "&<>\"'";
    const unsigned char *bytes = (const unsigned char *)text;
    size_t remaining = strlen(text);
    while (remaining != 0) {
        unsigned char ch = *bytes;
        size_t width = utf8_width(bytes, remaining);
        if (width == 0) {
            if (format == TEXT_TXT) fprintf(output, "\\x%02X", (unsigned)ch);
            else fputs(format == TEXT_JSON ? "\\ufffd" : "&#xfffd;", output);
            width = 1;
        } else if (width > 1) {
            fwrite(bytes, 1, width, output);
        } else if (format == TEXT_JSON) {
            if (ch == '"' || ch == '\\') fprintf(output, "\\%c", ch);
            else if (ch < 0x20 || ch == 0x7f)
                fprintf(output, "\\u%04x", (unsigned)ch);
            else fputc(ch, output);
        } else if (format == TEXT_HTML && strchr(symbols, ch)) {
            const char *entities[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};
            size_t index = (size_t)(strchr(symbols, ch) - symbols);
            fputs(entities[index], output);
        } else if (ch < 0x20 || ch == 0x7f) {
            fprintf(output, "\\x%02X", (unsigned)ch);
        } else if (format == TEXT_TXT && ch == '\\') {
            fputs("\\\\", output);
        } else {
            fputc(ch, output);
        }
        bytes += width;
        remaining -= width;
    }
    if (format == TEXT_JSON) fputc('"', output);
}

static int compare_groups(const void *left, const void *right) {
    const LibraryGroup *a = left, *b = right;
    if (a->count != b->count) return a->count > b->count ? -1 : 1;
    int names = strcmp(a->name ? a->name : "", b->name ? b->name : "");
    if (names) return names;
    if (a->architecture.machine != b->architecture.machine)
        return a->architecture.machine < b->architecture.machine ? -1 : 1;
    if (a->architecture.elf_class != b->architecture.elf_class)
        return a->architecture.elf_class < b->architecture.elf_class ? -1 : 1;
    return (a->architecture.byte_order > b->architecture.byte_order) -
           (a->architecture.byte_order < b->architecture.byte_order);
}

static int compare_usages(const void *left, const void *right) {
    const Usage *a = left, *b = right;
    return strcmp(a->path, b->path);
}

static void format_architecture(char text[96], Architecture architecture) {
    snprintf(text, 96, "e_machine=%u ELF%u %s", (unsigned)architecture.machine,
             architecture.elf_class == ELFCLASS64 ? 64U : 32U,
             architecture.byte_order == ELFDATA2LSB ? "little endian" : "big endian");
}

static void write_field(FILE *output, TextFormat format, const char *key, const char *label, const char *value) {
    if (format == TEXT_HTML) fprintf(output, "<tr><th>%s</th><td>", label);
    else fprintf(output, format == TEXT_JSON ? "\"%s\":" : "%s: ", format == TEXT_JSON ? key : label);
    write_text(output, value, format);
    fputs(format == TEXT_HTML ? "</td></tr>\n" : format == TEXT_JSON ? ",\n" : "\n", output);
}

typedef enum { VIEW_MATCHES, VIEW_NEEDED, VIEW_STATIC } ReportView;

static void write_groups(FILE *output, TextFormat format, const ScanResult *result,
                           ReportView view, const TargetLibrary *target) {
    bool reverse = view == VIEW_MATCHES, statics = view == VIEW_STATIC;
    if (format == TEXT_HTML)
        fputs("<table><thead><tr><th>Библиотека</th><th>Архитектура</th><th>Программ</th>"
              "<th>Совпадение</th><th>Пути программ</th></tr></thead><tbody>\n", output);
    if (format == TEXT_JSON) fputs("[\n", output);
    size_t emitted = 0;
    for (size_t i = 0; i < result->group_count; ++i) {
        const LibraryGroup *group = &result->groups[i];
        if ((group->name == NULL) != statics || (reverse && !group->matched)) continue;
        size_t amount = reverse ? group->matched : group->count;
        const char *kind = NULL;
        if (reverse) kind = strcmp(group->name, target->name) == 0 ? "exact" : "base";
        char architecture[96];
        format_architecture(architecture, group->architecture);
        if (format == TEXT_JSON && !statics) {
            if (emitted++) fputs(",\n", output);
            fputs("{\"name\":", output);
            write_text(output, group->name, format);
            fprintf(output, ",\"architecture\":{\"e_machine\":%u,\"elf_class\":%u,\"byte_order\":%u},"
                    "\"file_count\":%zu", (unsigned)group->architecture.machine,
                    group->architecture.elf_class == ELFCLASS64 ? 64U : 32U, (unsigned)group->architecture.byte_order, amount);
            if (reverse) {
                fputs(",\"match_type\":", output);
                write_text(output, kind, format);
            }
            fputs(",\"files\":[", output);
        } else if (format != TEXT_JSON) {
            fputs(format == TEXT_HTML ? "<tr><td>" : "Группа: ", output);
            write_text(output, statics ? "Статический ELF" : group->name, format);
            fprintf(output, format == TEXT_HTML ? "</td><td>%s</td><td>%zu</td><td>%s</td><td><ul>" :
                    "\nАрхитектура: %s\nКоличество программ: %zu\nТип совпадения: %s\n",
                    architecture, amount, kind ? kind : "-");
        }
        size_t written = 0;
        for (size_t j = 0; j < group->count; ++j) {
            if (reverse && !group->files[j].matches) continue;
            if (format == TEXT_JSON) {
                if (statics ? emitted : written) fputc(',', output);
                if (statics) ++emitted;
            }
            if (format != TEXT_JSON) fputs(format == TEXT_HTML ? "<li>" : "  ", output);
            if (format == TEXT_JSON && statics) fputs("{\"path\":", output);
            write_text(output, group->files[j].path, format);
            if (format == TEXT_JSON && statics)
                fprintf(output, ",\"architecture\":{\"e_machine\":%u,\"elf_class\":%u,\"byte_order\":%u}}",
                        (unsigned)group->architecture.machine, group->architecture.elf_class == ELFCLASS64 ? 64U : 32U,
                        (unsigned)group->architecture.byte_order);
            if (format != TEXT_JSON) fputs(format == TEXT_HTML ? "</li>" : "\n", output);
            ++written;
        }
        if (format != TEXT_JSON || !statics)
            fputs(format == TEXT_HTML ? "</ul></td></tr>\n" : format == TEXT_JSON ? "]}" : "\n", output);
    }
    if (format == TEXT_HTML) fputs("</tbody></table>\n", output);
    if (format == TEXT_JSON) fputs("\n]", output);
}

static int compare_matches(const void *left, const void *right) {
    LibraryGroup a = *(const LibraryGroup *)left, b = *(const LibraryGroup *)right;
    a.count = a.matched;
    b.count = b.matched;
    return compare_groups(&a, &b);
}

static void write_report(FILE *output, TextFormat format, const Options *options,
                           const TargetLibrary *target, ScanResult *result, const char *date) {
    char architecture[96];
    format_architecture(architecture, target->architecture);
    if (format == TEXT_HTML)
        fputs("<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"UTF-8\">"
              "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
              "<title>bldd - отчёт</title><style>body{font:16px sans-serif;margin:2rem;color:#222}"
              "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #aaa;"
              "padding:.5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#eee}"
              "ul{margin:0;padding-left:1.2rem}</style></head><body><h1>bldd - прямые зависимости</h1>"
              "<h2>Параметры запуска</h2><table>\n", output);
    else fputs(format == TEXT_JSON ? "{\n" : "bldd - прямые зависимости DT_NEEDED\n\n", output);
    write_field(output, format, "generated_at", "Дата", date);
    write_field(output, format, "library", "Исходная библиотека", options->library);
    write_field(output, format, "resolved_path", "Путь к библиотеке", target->resolved_path);
    write_field(output, format, "scan_root", "Каталог", options->directory);
    write_field(output, format, "target_architecture", "Архитектура библиотеки", target->resolved_path ? architecture : NULL);
    if (format == TEXT_JSON)
        fprintf(output, "\"architecture_verified\":%s,\n\"scan_complete\":%s,\n\"statistics\":{\n",
                target->resolved_path ? "true" : "false", result->incomplete ? "false" : "true");
    else
        write_field(output, format, "", "Архитектура проверена",
                    target->resolved_path ? "да" : "нет - совпадения только по имени");
    if (format != TEXT_JSON)
        write_field(output, format, "", "Статус", result->incomplete ?
                    "Сканирование завершено не полностью: некоторые файлы или каталоги пропущены" : "Сканирование завершено");
    if (format == TEXT_HTML) fputs("</table><h2>Статистика</h2><table>\n", output);
    const char *keys[] = {"inspected_files", "executable_count", "static_count", "shared_object_count",
                          "invalid_elf_files", "skipped_files", "matched_programs", "library_count"};
    const char *labels[] = {"Проверенные файлы", "Исполняемые ELF", "Статические ET_EXEC",
                            "Разделяемые объекты", "Повреждённые ELF", "Пропущенные файлы и каталоги",
                            "Программы с найденной зависимостью", "Все группы DT_NEEDED"};
    size_t values[] = {result->inspected, result->executables, result->statics, result->shared,
                       result->invalid, result->skipped, result->matched_programs, result->library_count};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (format == TEXT_JSON) fprintf(output, "%s\"%s\":%zu", i ? ",\n" : "", keys[i], values[i]);
        else fprintf(output, format == TEXT_HTML ? "<tr><th>%s</th><td>%zu</td></tr>\n" : "%s: %zu\n",
                     labels[i], values[i]);
    }
    if (format == TEXT_HTML) fputs("</table>\n", output);
    if (format == TEXT_JSON) fputs("},\n", output);
    const char *sections[] = {"reverse_search", "all_needed", "static_executables"};
    const char *titles[] = {"Обратный поиск", "Все зависимости DT_NEEDED исполняемых файлов", "Статические исполняемые ELF"};
    for (ReportView view = VIEW_MATCHES; view <= VIEW_STATIC; ++view) {
        if (result->group_count > 1)
            qsort(result->groups, result->group_count, sizeof(*result->groups),
                  view == VIEW_MATCHES ? compare_matches : compare_groups);
        if (format == TEXT_JSON) fprintf(output, "%s\"%s\":", view ? ",\n" : "", sections[view]);
        else fprintf(output, format == TEXT_HTML ? "<h2>%s</h2>\n" : "\n%s\n", titles[view]);
        write_groups(output, format, result, view, target);
    }
    fputs(format == TEXT_HTML ? "<p>base - совпадение по имени .so без версии; совместимость ABI не проверяется.</p></body></html>\n" :
          format == TEXT_JSON ? "\n}\n" : "base - совпадение по имени .so без версии; совместимость ABI не проверяется.\n", output);
}

static bool output_reports(const Options *options, const TargetLibrary *target, ScanResult *result) {
    for (size_t i = 0; i < result->group_count; ++i)
        if (result->groups[i].count > 1)
            qsort(result->groups[i].files, result->groups[i].count, sizeof(Usage), compare_usages);
    time_t now = time(NULL);
    struct tm local;
    char date[64];
    if (now == (time_t)-1 || !localtime_r(&now, &local) ||
        !strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S%z", &local)) return false;
    bool success = true;
    for (int index = -1; index < 3; ++index) {
        if (index >= 0 && !options->reports[index]) continue;
        FILE *output = stdout;
        if (index >= 0) {
            int fd = open(options->reports[index], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd < 0) {
                fprintf(stderr, "Отчёт \"%s\" не создан: %s.\n", options->reports[index], strerror(errno));
                success = false;
                continue;
            }
            output = fdopen(fd, "w");
            if (!output) {
                fprintf(stderr, "Не удалось открыть отчёт \"%s\": %s.\n", options->reports[index], strerror(errno));
                close(fd);
                success = false;
                continue;
            }
        }
        write_report(output, index < 0 ? TEXT_TXT : (TextFormat)index, options, target, result, date);
        bool failed = ferror(output) != 0;
        if (fflush(output) != 0) failed = true;
        if (index >= 0 && fclose(output) != 0) failed = true;
        if (failed) {
            fprintf(stderr, "Не удалось записать или закрыть отчёт \"%s\". Файл может быть записан не полностью.\n",
                    index < 0 ? "stdout" : options->reports[index]);
            success = false;
        }
    }
    return success;
}

int main(int argc, char **argv) {
    Options options = {0};
    int parsed = parse_options(argc, argv, &options);
    if (parsed > 0) {
        print_help(argv[0]);
        return EXIT_SUCCESS;
    }
    if (parsed < 0) {
        fprintf(stderr, "Неверные аргументы. Справка: %s -h\n", argv[0]);
        return EXIT_FAILURE;
    }
    TargetLibrary target;
    if (!prepare_target(options.library, &target)) return EXIT_FAILURE;
    char *root = strdup(options.directory);
    ScanResult result = {0};
    struct stat status;
    bool success = false;
    if (root != NULL) {
        size_t length = strlen(root);
        while (length > 1 && root[length - 1] == '/') root[--length] = '\0';
        success = lstat(root, &status) == 0 && S_ISDIR(status.st_mode) && scan_path(root, 0, &target, &result);
    }
    if (success) success = output_reports(&options, &target, &result);
    if (!success) fprintf(stderr, "Ошибка: не удалось завершить сканирование или сохранить отчёты.\n");
    free_scan_result(&result);
    free(root);
    free(target.resolved_path);
    return success ? EXIT_SUCCESS : EXIT_FAILURE;
}

