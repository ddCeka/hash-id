# License: GNU GPL v3.0+

CC          ?= gcc
STRIP       ?= strip
WARNFLAGS    = -Wall -Wextra
CFLAGS      ?= $(WARNFLAGS) -O2
DEBUGFLAGS  ?= $(WARNFLAGS) -g -O0
LDLIBS      ?= -lreadline
PREFIX      ?= /usr/local

FILES        = main.c select.c
HEADERS      = select.h
BIN          = hash-id
TEST         = ../test/test.sh

.PHONY: all release debug install uninstall test clean

all: release

release: $(FILES) $(HEADERS)
	$(CC) $(CFLAGS) $(FILES) -o $(BIN) $(LDLIBS)
	$(STRIP) $(BIN)

debug: $(FILES) $(HEADERS)
	$(CC) $(DEBUGFLAGS) $(FILES) -o $(BIN) $(LDLIBS)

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
