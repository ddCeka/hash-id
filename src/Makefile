# License: GNU GPL v3.0+

CC=gcc
FILES=main.c select.c
BIN=hash-id

all: main.c select.c
	$(CC) $(FILES) -o $(BIN) -lreadline

install: main.c select.c $(BIN).1
	$(CC) $(FILES) -o $(BIN) -lreadline
	cp $(BIN) $PREFIX/bin
	cp $(BIN).1 $PREFIX/share/man/man1
	makewhatis

uninstall: $PREFIX/bin/$(BIN) $PREFIX/share/man/man1/$(BIN).1
	rm $PREFIX/bin/$(BIN) $PREFIX/share/man/man1/$(BIN).1
