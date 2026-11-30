CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -O2

bldd: main.c
	$(CC) $(CFLAGS) main.c -o bldd

clean:
	rm -f bldd

rebuild:
	$(MAKE) clean
	$(MAKE) bldd

.PHONY: clean rebuild
