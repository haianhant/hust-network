CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -std=c11
LDLIBS ?= -lcurl -ljson-c

APP := resolver
SRC := resolver.c

.PHONY: all clean

all: $(APP)

$(APP): $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

clean:
	rm -f $(APP) *.o links.csv text.csv videos.csv
