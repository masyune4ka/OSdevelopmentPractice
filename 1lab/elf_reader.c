#define _POSIX_C_SOURCE 200809L
#include "elf_reader.h"

#include <elf.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    for (unsigned char *bytes = buffer; size; ) {
        ssize_t count = pread(fd, bytes, size > 65536 ? 65536 : size, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        bytes += count;
        offset += (uint64_t)count;
        size -= (size_t)count;
    }
    return true;
}

static uint64_t decode_uint(const unsigned char *bytes, size_t size, bool little) {
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i) value = (value << 8) | bytes[little ? size - i - 1 : i];
    return value;
}

void free_elf_info(ElfInfo *info) {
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
    const unsigned char *bytes = file->data + file->phoff + index * (file->is64 ? 56U : 32U);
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
        const unsigned char *candidate = file->data + ph.offset + (address - ph.vaddr);
        if (found && candidate != found) return NULL;
        found = candidate;
    }
    return found;
}

static ElfStatus read_dynamic(const ElfFile *file, const ProgramHeader *dynamic, ElfInfo *info) {
    size_t step = file->is64 ? 16 : 8;
    const unsigned char *entries = file->data + dynamic->offset;
    if (!dynamic->filesz || dynamic->filesz % step) return ELF_INVALID;
    uint64_t strtab = 0, strsz = 0;
    bool have_table = false, have_size = false;
    size_t needed = 0, length = 0;
    for (; length < dynamic->filesz; length += step) {
        uint64_t tag = decode_uint(entries + length, step / 2, file->little);
        uint64_t value = decode_uint(entries + length + step / 2, step / 2, file->little);
        if (tag == DT_NULL) break;
        if (tag == DT_STRTAB) {
            if (have_table && strtab != value) return ELF_INVALID;
            strtab = value;
            have_table = true;
        } else if (tag == DT_STRSZ) {
            if (have_size && strsz != value) return ELF_INVALID;
            strsz = value;
            have_size = true;
        } else if (tag == DT_FLAGS_1) {
            info->pie |= (value & DF_1_PIE) != 0;
        } else if (tag == DT_NEEDED) ++needed;
    }
    if (length == dynamic->filesz) return ELF_INVALID;
    if (!needed && !have_table && !have_size) return ELF_OK;
    const unsigned char *strings = virtual_span(file, strtab, strsz);
    if (!have_table || !have_size || !strsz || !strings || strings[0] || strings[strsz - 1]) return ELF_INVALID;
    if (needed && !(info->needed = calloc(needed, sizeof(*info->needed)))) return ELF_NO_MEMORY;
    for (size_t pos = 0; pos < length; pos += step) {
        if (decode_uint(entries + pos, step / 2, file->little) != DT_NEEDED) continue;
        uint64_t index = decode_uint(entries + pos + step / 2, step / 2, file->little);
        if (index >= strsz || !strings[index]) return ELF_INVALID;
        info->needed[info->needed_count++] = (const char *)strings + index;
    }
    return ELF_OK;
}

ElfStatus parse_elf_fd(int fd, const struct stat *status, ElfInfo *info) {
    *info = (ElfInfo){0};
    unsigned char signature[SELFMAG];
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
    bool has_load = false;
    for (size_t i = 0; i < file.phnum; ++i) {
        ProgramHeader ph;
        if (!read_program_header(&file, i, &ph)) goto done;
        if (ph.type == PT_LOAD) {
            has_load = true;
        } else if (ph.type == PT_INTERP) {
            const unsigned char *text = file.data + ph.offset;
            if (info->has_interp || ph.filesz < 2 || !text[0] || text[ph.filesz - 1]) goto done;
            info->has_interp = true;
        } else if (ph.type == PT_DYNAMIC) {
            if (info->has_dynamic) goto done;
            dynamic = ph;
            info->has_dynamic = true;
        }
    }
    if ((info->type == ET_EXEC || info->type == ET_DYN) && !has_load) goto done;
    result = info->has_dynamic ? read_dynamic(&file, &dynamic, info) : ELF_OK;
done:
    if (result != ELF_OK) free_elf_info(info);
    return result;
}

unsigned architecture_key(Architecture arch) {
    return ((unsigned)arch.machine << 16) | ((unsigned)arch.elf_class << 8) | arch.byte_order;
}
