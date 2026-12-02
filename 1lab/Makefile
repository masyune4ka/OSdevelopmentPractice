CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -O2

bldd: main.c elf_reader.c scan.c report.c elf_reader.h scan.h report.h
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@

clean:
	rm -f bldd

rebuild:
	$(MAKE) clean
	$(MAKE) bldd

.PHONY: clean rebuild
