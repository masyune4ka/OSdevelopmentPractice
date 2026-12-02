#ifndef REPORT_H
#define REPORT_H

#include "scan.h"

typedef enum { TEXT_TXT, TEXT_HTML, TEXT_JSON } TextFormat;

typedef struct {
    const char *library, *directory, *reports[3];
} Options;

bool output_reports(const Options *options, const TargetLibrary *target, ScanResult *result);

#endif
