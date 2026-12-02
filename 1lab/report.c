#define _GNU_SOURCE
#include "report.h"

#include <elf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static int compare_groups(const void *left, const void *right, void *target) {
    const LibraryGroup *a = left, *b = right;
    bool reverse = *(const bool *)target;
    size_t a_count = reverse ? a->matched : a->count, b_count = reverse ? b->matched : b->count;
    if (a_count != b_count) return a_count > b_count ? -1 : 1;
    int names = strcmp(a->name, b->name);
    if (names) return names;
    unsigned a_key = architecture_key(a->architecture), b_key = architecture_key(b->architecture);
    return (a_key > b_key) - (a_key < b_key);
}

static int compare_usages(const void *left, const void *right) {
    const Usage *a = left, *b = right;
    return strcmp(a->path, b->path);
}

static void format_architecture(char text[96], Architecture architecture) {
    const char *name = "ELF";
    switch (architecture.machine) {
    case EM_386: name = "x86"; break;
    case EM_X86_64: name = "x86-64"; break;
    case EM_ARM: name = "ARM"; break;
    case EM_AARCH64: name = "AArch64"; break;
    case EM_RISCV: name = "RISC-V"; break;
    }
    snprintf(text, 96, "%s (e_machine=%u) ELF%u %s", name, (unsigned)architecture.machine,
             architecture.elf_class == ELFCLASS64 ? 64U : 32U,
             architecture.byte_order == ELFDATA2LSB ? "little endian" : "big endian");
}

static int compare_programs(const void *left, const void *right) {
    const Executable *a = left, *b = right;
    if (a->needed_count != b->needed_count) return a->needed_count > b->needed_count ? -1 : 1;
    return strcmp(a->path, b->path);
}

typedef struct {
    FILE *output;
    TextFormat format;
    const char *const *columns;
    size_t count, column, rows;
} Table;

static Table begin_table(FILE *output, TextFormat format, const char *title,
                         const char *key, const char *const *columns, size_t count) {
    if (format == TEXT_JSON) fprintf(output, ",\n\"%s\":[", key);
    else if (format == TEXT_TXT) fprintf(output, "\n%s\n", title);
    else {
        fprintf(output, "<h2>%s</h2><table><thead><tr>", title);
        for (size_t i = 0; i < count; ++i) fprintf(output, "<th>%s</th>", columns[i]);
        fputs("</tr></thead><tbody>\n", output);
    }
    return (Table){output, format, columns, count, 0, 0};
}

static void cell(Table *table, const char *text, size_t number) {
    FILE *out = table->output;
    size_t column = table->column++;
    if (table->format == TEXT_JSON) {
        if (!column) fputs(table->rows++ ? ",\n{" : "\n{", out);
        else fputc(',', out);
        fprintf(out, "\"%s\":", table->columns[column]);
    } else if (table->format == TEXT_HTML) {
        fputs(column ? "<td>" : "<tr><td>", out);
    } else if (column) {
        fputs(" | ", out);
    }
    if (text) write_text(out, text, table->format);
    else fprintf(out, "%zu", number);
    if (table->format == TEXT_HTML) fputs("</td>", out);
    if (table->column == table->count) {
        fputs(table->format == TEXT_JSON ? "}" : table->format == TEXT_HTML ? "</tr>\n" : "\n", out);
        table->column = 0;
    }
}

static void end_table(Table table) {
    if (table.format == TEXT_JSON) fputs("\n]", table.output);
    else if (table.format == TEXT_HTML) fputs("</tbody></table>\n", table.output);
}

static void write_groups(FILE *out, TextFormat format, ScanResult *result, const char *target) {
    bool reverse = target != NULL;
    static const char *const columns[] = {"library", "architecture", "file_count", "match_type", "files"};
    Table table = begin_table(out, format, reverse ? "Обратный поиск" : "Все зависимости DT_NEEDED",
                              reverse ? "reverse_search" : "all_needed", columns, 5);
    if (result->group_count > 1)
        qsort_r(result->groups, result->group_count, sizeof(*result->groups), compare_groups, &reverse);
    for (size_t i = 0; i < result->group_count; ++i) {
        const LibraryGroup *group = &result->groups[i];
        if (reverse && !group->matched) continue;
        char arch[96];
        format_architecture(arch, group->architecture);
        cell(&table, group->name, 0);
        cell(&table, arch, 0);
        cell(&table, NULL, reverse ? group->matched : group->count);
        cell(&table, reverse ? (!strcmp(group->name, target) ? "exact" : "base") : "-", 0);
        /* The final column contains a list of paths. */
        if (format == TEXT_JSON) fputs(",\"files\":[", out);
        if (format == TEXT_HTML) fputs("<td><ul>", out);
        bool first = true;
        for (size_t j = 0; j < group->count; ++j) {
            if (reverse && !group->files[j].matches) continue;
            if (format == TEXT_JSON && !first) fputc(',', out);
            first = false;
            if (format != TEXT_JSON) fputs(format == TEXT_HTML ? "<li>" : "\n  ", out);
            write_text(out, group->files[j].path, format);
            if (format == TEXT_HTML) fputs("</li>", out);
        }
        fputs(format == TEXT_JSON ? "]}" : format == TEXT_HTML ? "</ul></td></tr>\n" : "\n", out);
        table.column = 0;
    }
    end_table(table);
}

static void write_programs(FILE *out, TextFormat format, const ScanResult *result, bool statics) {
    static const char *const columns[] = {"path", "architecture", "needed_count", "matches", "linkage"};
    Table table = begin_table(out, format, statics ? "Статические исполняемые ELF" :
                              "Исполняемые файлы по числу зависимостей",
                              statics ? "static_executables" : "executables", columns, 5);
    for (size_t i = 0; i < result->executables; ++i) {
        const Executable *program = &result->programs[i];
        if (statics && !program->statically_linked) continue;
        char arch[96];
        format_architecture(arch, program->architecture);
        cell(&table, program->path, 0);
        cell(&table, arch, 0);
        cell(&table, NULL, program->needed_count);
        cell(&table, program->matches ? "да" : "нет", 0);
        cell(&table, program->statically_linked ? "static" : "dynamic", 0);
    }
    end_table(table);
}

static void write_report(FILE *out, TextFormat format, const Options *options,
                         const TargetLibrary *target, ScanResult *result, const char *date) {
    if (format == TEXT_HTML)
        fputs("<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><title>bldd</title>"
              "<style>body{font:16px sans-serif;margin:2rem}table{border-collapse:collapse}"
              "th,td{border:1px solid #aaa;padding:.5rem;vertical-align:top}</style>"
              "<body><h1>bldd — прямые зависимости</h1>", out);
    if (format == TEXT_JSON) fputs("{\"tool\":\"bldd\"", out);
    static const char *const labels[] = {"Параметр", "Значение"};
    Table summary = begin_table(out, format, "Параметры запуска", "parameters", labels, 2);
    char arch[96];
    format_architecture(arch, target->architecture);
    const char *fields[][2] = {
        {"Дата", date}, {"Библиотека", options->library}, {"Путь к библиотеке", target->resolved_path},
        {"Каталог", options->directory}, {"Архитектура библиотеки", arch},
        {"Статус", result->incomplete ? "Некоторые файлы пропущены" : "Сканирование завершено"}
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        cell(&summary, fields[i][0], 0);
        cell(&summary, fields[i][1], 0);
    }
    end_table(summary);
    Table stats = begin_table(out, format, "Статистика", "statistics", labels, 2);
    const char *names[] = {"Проверенные файлы", "Исполняемые ELF", "Статические ELF", "Разделяемые объекты",
                           "Повреждённые ELF", "Пропущенные", "Программы с совпадением", "Группы DT_NEEDED"};
    size_t values[] = {result->inspected, result->executables, result->statics, result->shared,
                       result->invalid, result->skipped, result->matched_programs, result->group_count};
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); ++i) {
        cell(&stats, names[i], 0);
        cell(&stats, NULL, values[i]);
    }
    end_table(stats);
    write_groups(out, format, result, target->name);
    write_groups(out, format, result, NULL);
    write_programs(out, format, result, true);
    write_programs(out, format, result, false);
    if (format == TEXT_JSON) fputs("\n}\n", out);
    if (format == TEXT_HTML) fputs("</body></html>\n", out);
}

bool output_reports(const Options *options, const TargetLibrary *target, ScanResult *result) {
    if (result->executables > 1)
        qsort(result->programs, result->executables, sizeof(*result->programs), compare_programs);
    for (size_t i = 0; i < result->group_count; ++i)
        if (result->groups[i].count > 1)
            qsort(result->groups[i].files, result->groups[i].count, sizeof(Usage), compare_usages);
    time_t now = time(NULL);
    struct tm local;
    char date[64];
    if (now == (time_t)-1 || !localtime_r(&now, &local) ||
        !strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S%z", &local)) return false;
    write_report(stdout, TEXT_TXT, options, target, result, date);
    bool success = fflush(stdout) == 0 && !ferror(stdout);
    for (TextFormat format = TEXT_TXT; format <= TEXT_JSON; ++format) {
        const char *path = options->reports[format];
        if (!path) continue;
        FILE *output = fopen(path, "wx");
        if (output) {
            write_report(output, format, options, target, result, date);
            bool failed = ferror(output);
            if (fclose(output) == 0 && !failed) continue;
        }
        fprintf(stderr, "Не удалось сохранить отчёт \"%s\": %s.\n", path, strerror(errno));
        success = false;
    }
    return success;
}
