# License: GNU GPL v3.0+

CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2
LDLIBS  ?= -lreadline
PREFIX  ?= /usr/local

FILES    = main.c select.c
HEADERS  = select.h
BIN      = hash-id
TEST     = ../test/test.sh

.PHONY: all install uninstall test clean

all: $(BIN)

$(BIN): $(FILES) $(HEADERS)
	$(CC) $(CFLAGS) $(FILES) -o $(BIN) $(LDLIBS)

install: $(BIN) $(BIN).1
	mkdir -p $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	cp $(BIN) $(DESTDIR)$(PREFIX)/bin/
	cp $(BIN).1 $(DESTDIR)$(PREFIX)/share/man/man1/
	-makewhatis

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN) $(DESTDIR)$(PREFIX)/share/man/man1/$(BIN).1

test: $(FILES) $(HEADERS) $(TEST)
	CC="$(CC)" $(TEST)

clean:
	rm -f $(BIN)
