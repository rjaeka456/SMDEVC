CC ?= gcc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -fPIC
LDFLAGS ?= -shared

LIB = libsmdevc_native.so
CLI = smdevc_cli
SRC = smdevc_native.c

.PHONY: all clean

all: $(LIB) $(CLI)

$(LIB): $(SRC) smdevc_native.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) -lm

$(CLI): smdevc_cli.c $(SRC) smdevc_native.h
	$(CC) $(CFLAGS) -o $@ smdevc_cli.c $(SRC) -lm

clean:
	rm -f $(LIB) $(CLI)
