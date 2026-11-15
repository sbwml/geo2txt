VERSION ?= 1.0.1
CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra -std=c99 -pedantic -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -DVERSION=\"$(VERSION)\"
LDFLAGS ?=

TARGET = geo2txt
SRCS = main.c

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all static debug clean install uninstall

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)

static: $(SRCS)
	$(CC) $(CFLAGS) -static $(SRCS) -o $(TARGET) $(LDFLAGS)

debug: $(SRCS)
	$(CC) -g3 -O0 -Wall -Wextra -std=c99 -pedantic -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -fsanitize=address,undefined $(SRCS) -o $(TARGET) $(LDFLAGS)

install: $(TARGET)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(TARGET) $(DESTDIR)$(BINDIR)/$(TARGET)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)

clean:
	rm -f $(TARGET) *.o
