#define _POSIX_C_SOURCE 200809L
#include "report.h"

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    opterr = 0;
    while ((option = getopt_long(argc, argv, ":h", long_options, NULL)) != -1) {
        if (option == 'h') return 1;
        if (option < TEXT_TXT || option > TEXT_JSON || options->reports[option] || !optarg[0]) return -1;
        options->reports[option] = optarg;
    }
    if (argc - optind != 2 || !argv[optind][0] || !argv[optind + 1][0]) return -1;
    options->library = argv[optind];
    options->directory = argv[optind + 1];
    for (size_t i = 0; i < 3; ++i)
        for (size_t j = i + 1; j < 3; ++j)
            if (options->reports[i] && options->reports[j] && strcmp(options->reports[i], options->reports[j]) == 0) return -1;
    return 0;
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
    TargetLibrary target = {0};
    if (!prepare_target(options.library, &target)) return EXIT_FAILURE;
    char *root = argv[optind + 1];
    ScanResult result = {0};
    struct stat status;
    bool success = lstat(root, &status) == 0 && S_ISDIR(status.st_mode) &&
                   scan_path(root, &target, &result) && output_reports(&options, &target, &result);
    if (!success) fprintf(stderr, "Ошибка: не удалось завершить сканирование или сохранить отчёты.\n");
    free_scan_result(&result);
    free(target.resolved_path);
    return success ? EXIT_SUCCESS : EXIT_FAILURE;
}

