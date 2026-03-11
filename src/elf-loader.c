// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

void *map_elf(const char *filename)
{
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	char a[4];
	char *celf = (char *) elf_contents;

	a[0] = 0x7F;
	a[1] = 'E';
	a[2] = 'L';
	a[3] = 'F';
	for (int i = 0; i < 4; i++) {
		if (celf[i] != a[i])
			exit(3);
	}

	if (celf[4] != 2)
		exit(4);

	/**
	 * Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory.
	 */
	Elf64_Ehdr *ehdr = (Elf64_Ehdr *) elf_contents;
	Elf64_Phdr *phdr = (Elf64_Phdr *) (elf_contents + ehdr->e_phoff);
	int ph_num = ehdr->e_phnum;
	size_t pagesize = getpagesize();
	uintptr_t loadbase = 0;
	int pie = 0;

	if (ehdr->e_type == ET_DYN) { // if program is PIE
		loadbase = 0x444555554000;
		pie = 1;
	}

	for (int i = 0; i < ph_num ; i++) {
		if (phdr[i].p_type == PT_LOAD) {
			// found page with PT load
			uintptr_t varr = phdr[i].p_vaddr + loadbase;
			size_t memsz = phdr[i].p_memsz;
			size_t filesz = phdr[i].p_filesz;
			off_t offset = phdr[i].p_offset;
			uintptr_t offaddr = varr & ~(pagesize - 1); // alligned address
			size_t offsize = varr - offaddr;
			size_t size = phdr[i].p_memsz + offsize;

			// Now mapping memory

			void *map = mmap((void *) offaddr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

			// Mapped memory

			if (map == MAP_FAILED)
				exit(1);

			memcpy(map + offsize, (char *) elf_contents + offset, phdr[i].p_filesz);
			// Copied memory
			int prot = 0;

			if (phdr[i].p_flags & PF_R)
				prot |= PROT_READ;
			if (phdr[i].p_flags & PF_W)
				prot |= PROT_WRITE;
			if (phdr[i].p_flags & PF_X)
				prot |= PROT_EXEC;

			mprotect((void *) offaddr, size, prot);
			// Protected memory
		}
	}

	/**
	 * Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 */

	void *sp = mmap(NULL, 4096*4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	sp += 4096*4096;
	sp = (void *)((unsigned long) sp & ~15);

	sp -= strlen(filename) + 1;
	char *filename_addr = sp;

	memcpy(sp, filename, strlen(filename) + 1);

	int envcount = 0;

	while (envp[envcount] != 0)
		envcount++;
	envcount -= 1;

	char **envaddr[envcount];

	for (int i = envcount; i >= 0 ; i--) {
		sp -= strlen(envp[i]) + 1;
		envaddr[i] = sp;
		memcpy(sp, envp[i], strlen(envp[i]) + 1);
	}

	char **argvaddr[argc];

	for (int i = argc - 1; i >= 0; i--) {
		sp -= strlen(argv[i]) + 1;
		argvaddr[i] = sp;
		memcpy(sp, argv[i], strlen(argv[i]) + 1);
	}

	sp = (void *)((unsigned long) sp & ~15);

	// PLATFORM
	sp -= 16;
	void *platformaddr = sp;

	memcpy(sp, "x86_64", sizeof("x86_64"));
	sp = (void *)((unsigned long) sp & ~15);

	// RAND numbers
	sp -= 16;
	void *randaddr = sp;
	__uint128_t r = rand();

	memcpy(sp, &r, 16);
	// come back later
	sp = (void *)((unsigned long) sp & ~15);

	long aux = 0;

	// values for AT_NULL
	sp = sp - 8;
	memset(sp, 0, 8);
	long flag_at = AT_NULL;

	sp = sp - 8;
	memcpy(sp, &flag_at, 8);
	// Put AT NULL ON STACK

	// values for AT_RANDOM
	sp = sp - 8;
	memcpy(sp, &randaddr, 8);
	sp = sp - 8;
	flag_at = AT_RANDOM;

	memcpy(sp, &flag_at, 8);
	// Put AT RANDOM ON STACK

	// values for AT_EXECFN
	sp = sp - 8;
	memcpy(sp, &filename_addr, 8);
	sp = sp - 8;
	flag_at = AT_EXECFN;
	memcpy(sp, &flag_at, 8);
	// Put AT EXECFN ON STACK

	// values for AT_ENTRY
	sp = sp - 8;
	aux = (long) (ehdr->e_entry + loadbase);
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_ENTRY;
	memcpy(sp, &flag_at, 8);
	// Put AT ENTRY ON STACK

	// values for AT_PAGESZ
	sp = sp - 8;
	aux = 4096;
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_PAGESZ;
	memcpy(sp, &flag_at, 8);

	// values for AT_BASE
	sp = sp - 8;
	aux = loadbase; // 0 if not-PIE
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_BASE;
	memcpy(sp, &flag_at, 8);
	// Put AT BASE ON STACK

	// values for AT_PHDR
	sp = sp - 8;
	if (pie)
		aux = (long) (ehdr->e_phoff + loadbase);
	else
		aux = (long) (phdr + loadbase);
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_PHDR;
	memcpy(sp, &flag_at, 8);
	// Put AT PHDR ON STACK

	// values for AT_PHNUM
	sp = sp - 8;
	aux = ehdr->e_phnum;
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_PHNUM;
	memcpy(sp, &flag_at, 8);

	// values for AT_PHENT
	sp = sp - 8;
	aux = sizeof(Elf64_Phdr);
	memcpy(sp, &aux, 8);
	sp = sp - 8;
	flag_at = AT_PHENT;
	memcpy(sp, &flag_at, 8);

	// values for AT_PLATFORM
	sp = sp - 8;
	memcpy(sp, &platformaddr, 8);
	sp = sp - 8;
	flag_at = AT_PLATFORM;
	memcpy(sp, &flag_at, 8);

	sp = sp - 8;
	memset(sp, 0, 8);

	for (int i = envcount; i >= 0; i--) {
		sp = sp - 8;
		memcpy(sp, &(envaddr[i]), 8);
	}

	sp = sp - 8;
	memset(sp, 0, 8);
	for (int i = argc - 1; i >= 0; i--) {
		sp = sp - 8;
		memcpy(sp, &(argvaddr[i]), 8);
	}
	sp = sp - 8;
	memcpy(sp, &argc, 8);

	// Set the entry point and the stack pointer
	void *entry = (void *) (ehdr->e_entry + loadbase);


	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
