#ifndef SCAN_H
#define SCAN_H

#include "elf_reader.h"

typedef struct {
    const char *name;
    char *resolved_path;
    Architecture architecture;
} TargetLibrary;

typedef struct {
    dev_t device;
    ino_t inode;
} FileId;

typedef struct {
    const char *path;
    bool matches;
} Usage;

typedef struct {
    char *name;
    Architecture architecture;
    Usage *files;
    size_t count, matched;
} LibraryGroup;

typedef struct {
    char *path;
    Architecture architecture;
    size_t needed_count;
    bool matches, statically_linked;
} Executable;

typedef struct {
    LibraryGroup *groups;
    size_t group_count;
    FileId *seen;
    size_t seen_count;
    Executable *programs;
    size_t inspected, executables, statics, shared, invalid, skipped, matched_programs;
    bool incomplete;
} ScanResult;

bool prepare_target(const char *argument, TargetLibrary *target);
bool scan_path(char *root, const TargetLibrary *target, ScanResult *result);
void free_scan_result(ScanResult *result);

#endif
