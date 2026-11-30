# License: GNU GPL v3.0+

CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2
LDLIBS  ?= -lreadline
PREFIX  ?= /usr/local

FILES    = main.c select.c
HEADERS  = select.h
BIN      = hash-id

.PHONY: all install uninstall clean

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

clean:
	rm -f $(BIN)
