CC      = gcc
CFLAGS  = -O2 -Wall

# Debian: kernel UAPI headers live under the multiarch path, clang -target bpf
# does not search it by default (asm/types.h). Compile-time only.
BPF_CFLAGS = -O2 -target bpf -I/usr/include/x86_64-linux-gnu

all: poc

poc.bpf.o: poc.bpf.c
	clang $(BPF_CFLAGS) -c $< -o $@

poc: poc.c poc.bpf.o
	$(CC) $(CFLAGS) -o $@ poc.c -lbpf

clean:
	rm -f poc poc.bpf.o

.PHONY: all clean
