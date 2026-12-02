#ifndef ELF_READER_H
#define ELF_READER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

typedef struct {
    uint16_t machine;
    unsigned char elf_class, byte_order;
} Architecture;

typedef struct {
    Architecture architecture;
    uint16_t type;
    bool has_interp, has_dynamic, pie;
    unsigned char *image;
    const char **needed;
    size_t needed_count;
} ElfInfo;

typedef enum { ELF_OK, ELF_NOT_ELF, ELF_INVALID, ELF_IO_ERROR, ELF_NO_MEMORY } ElfStatus;

ElfStatus parse_elf_fd(int fd, const struct stat *status, ElfInfo *info);
void free_elf_info(ElfInfo *info);
unsigned architecture_key(Architecture arch);

#endif
