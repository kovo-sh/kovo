# Build on the HOST with clang, bpftool and libbpf (kernel with BTF: /sys/kernel/btf/vmlinux).
CLANG ?= clang
BPFTOOL ?= bpftool
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

kovo-sensor-bpf: kovo-sensor-bpf.c kovo-sensor-bpf.skel.h kovo-sensor-bpf.h
	$(CC) -O2 -Wall -Wextra -o $@ kovo-sensor-bpf.c -lbpf -lelf -lz

kovo-sensor-bpf.skel.h: kovo-sensor-bpf.bpf.o
	$(BPFTOOL) gen skeleton $< name kovo_sensor_bpf > $@

kovo-sensor-bpf.bpf.o: kovo-sensor-bpf.bpf.c kovo-sensor-bpf.h vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -f kovo-sensor-bpf kovo-sensor-bpf.bpf.o kovo-sensor-bpf.skel.h vmlinux.h

.PHONY: clean
