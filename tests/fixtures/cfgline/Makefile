CC ?= cc
CFLAGS ?= -g -O1
CPPFLAGS += -Iinclude

all: cfgline

libcfgline.a: cfgline.o
	ar rcs $@ $^

cfgline: main.o libcfgline.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ main.o libcfgline.a

%.o: src/%.c include/cfgline.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

test: cfgline
	test "$$(./cfgline color=blue)" = blue

clean:
	rm -f *.o *.a cfgline

.PHONY: all test clean
